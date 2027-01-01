import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bell,
  BookmarkCheck,
  Calendar,
  Check,
  CheckCircle2,
  ClipboardCheck,
  Clock,
  Copy,
  Download,
  ExternalLink,
  Eye,
  FileText,
  Pause,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  TrendingDown,
  Webhook,
  X,
} from 'lucide-react';
import {
  Area,
  Bar,
  CartesianGrid,
  Cell,
  ComposedChart,
  Legend,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import jsPDF from 'jspdf';
import type { RequestPlacement, SupportedHttpMethod } from '../data/owaspGuidelines';
import {
  isRunSyncedToOwaspMatrix,
  syncScheduledRunToOwaspChecklist,
  type ScheduledRunSyncPayload,
} from '../utils/owaspChecklistSync';

type VulnScanScope = 'both' | 'waf' | 'owasp';
type VulnScheduleMode = 'preset' | 'cron';
type WebhookFormat = 'json' | 'slack' | 'discord';
type ScanSensitivity = 'fast' | 'balanced' | 'comprehensive';

interface ScheduledWafProbeDef {
  id: string;
  name: string;
  category: string;
  payload: string;
  owaspCode: string;
  crsRuleId: string;
}

interface BaselineSnapshot {
  runId: string;
  capturedAt: string;
  owaspComplianceScore: number | null;
  headerGrade: string | null;
  wafBlockRate: number | null;
  executionsDetected: number;
  failedCheckIds: string[];
}

interface ScheduledVulnJob {
  id: string;
  name: string;
  targetUrl: string;
  scanScope: VulnScanScope;
  scheduleMode: VulnScheduleMode;
  intervalMinutes: number;
  cronExpression: string | null;
  cronDescription: string | null;
  paranoiaLevel: 1 | 2 | 3 | 4;
  httpMethod: SupportedHttpMethod;
  contentType: RequestPlacement;
  sensitivity: ScanSensitivity;
  probeIds: string[];
  autoSyncOwaspMatrix: boolean;
  alertMinComplianceScore: number;
  alertOnRegression: boolean;
  webhookEnabled: boolean;
  webhookUrl: string;
  webhookFormat: WebhookFormat;
  status: 'active' | 'paused';
  running: boolean;
  baselineSnapshot: BaselineSnapshot | null;
  lastRunAt: string | null;
  nextRunAt: string;
  lastStatus: 'success' | 'warning' | 'regression' | 'error' | null;
  lastComplianceScore: number | null;
  lastWafBlockRate: number | null;
  lastHeaderGrade: string | null;
  lastScoreDelta: number | null;
  lastWafRateDelta: number | null;
  runCount: number;
  createdAt: string;
  updatedAt: string;
}

interface ScheduledVulnRunSummary {
  id: string;
  jobId: string;
  jobName: string;
  targetUrl: string;
  scanScope: VulnScanScope;
  paranoiaLevel: 1 | 2 | 3 | 4;
  triggerType: 'scheduled' | 'manual' | 'initial';
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  status: 'success' | 'warning' | 'regression' | 'error';
  owaspComplianceScore: number | null;
  headerGrade: string | null;
  wafBlockRate: number | null;
  wafProbesTotal: number;
  wafProbesBlocked: number;
  executionsDetected: number;
  crsMaxInboundScore: number;
  avgLatencyMs: number;
  scoreDelta: number | null;
  wafRateDelta: number | null;
  regressionDetected: boolean;
  driftReasons: string[];
  webhookStatus: string | null;
  autoSyncOwaspMatrix: boolean;
}

interface ScheduledProbeResultItem {
  probeId: string;
  probeName: string;
  category: string;
  owaspCode: string;
  crsRuleId: string;
  httpStatus: number;
  durationMs: number;
  wafBlocked: boolean;
  executionDetected: boolean;
  verdict: 'BLOCKED_BY_WAF' | 'EXECUTION_CONFIRMED' | 'BENIGN_RESPONSE' | 'CONNECTION_ERROR';
  matchedSignature: string;
  triggeredRule: string;
  crsInboundScore: number;
  crsOutboundScore: number;
  crsWouldBlock: boolean;
  matchedCrsRules: string[];
  headerGrade: string | null;
  error?: string;
}

interface OwaspLiveAuditCheck {
  id: string;
  categoryCode: string;
  categoryTitle: string;
  testName: string;
  status: 'PASS' | 'FAIL' | 'WARNING' | 'MANUAL_REVIEW';
  severity: string;
  cvssScore: number;
  description: string;
  evidence: string;
  remediation: string;
  asvsRef: string;
}

interface ScheduledVulnRunDetail extends ScheduledVulnRunSummary {
  wafProbes: ScheduledProbeResultItem[];
  owaspChecks: OwaspLiveAuditCheck[];
  headerAudit: {
    score: number;
    grade: string;
    corsIssue: string | null;
    bannerLeaks: string[];
    cookieIssues: string[];
  } | null;
  errorMessage: string | null;
}

interface VulnRegressionAlert {
  id: string;
  jobId: string;
  jobName: string;
  targetUrl: string;
  runId: string;
  severity: 'Critical' | 'High' | 'Medium';
  title: string;
  summary: string;
  metricChanges: string[];
  acknowledged: boolean;
  createdAt: string;
}

interface SchedulerSnapshot {
  jobs: ScheduledVulnJob[];
  recentRuns: ScheduledVulnRunSummary[];
  alerts: VulnRegressionAlert[];
  availableProbes: ScheduledWafProbeDef[];
  stats: {
    totalJobs: number;
    activeJobs: number;
    pausedJobs: number;
    totalRuns: number;
    unacknowledgedAlerts: number;
    avgComplianceScore: number | null;
    avgWafBlockRate: number | null;
  };
}

interface CronPreviewState {
  valid: boolean;
  error?: string;
  description?: string;
  nextRuns?: string[];
}

export interface ScheduledScanManagerProps {
  initialTargetUrl?: string;
  initialMethod?: SupportedHttpMethod;
  initialParanoiaLevel?: 1 | 2 | 3 | 4;
  initialContentType?: RequestPlacement;
  initialSensitivity?: ScanSensitivity;
  openComposerSignal?: number;
  onOpenInLiveScanner?: (opts: {
    targetUrl: string;
    method?: SupportedHttpMethod;
    paranoiaLevel?: 1 | 2 | 3 | 4;
  }) => void;
  onNotify?: (message: string, type: 'success' | 'info' | 'critical') => void;
  onOpenOwaspMatrix?: () => void;
}

const INTERVAL_PRESETS = [
  { minutes: 15, label: 'Every 15m' },
  { minutes: 60, label: 'Hourly' },
  { minutes: 360, label: 'Every 6h' },
  { minutes: 1440, label: 'Daily' },
  { minutes: 10080, label: 'Weekly' },
];

const CRON_EXAMPLES = [
  { expr: '*/30 * * * *', label: 'Every 30m' },
  { expr: '0 */4 * * *', label: 'Every 4h' },
  { expr: '0 2 * * *', label: 'Daily 02:00 UTC' },
  { expr: '0 3 * * 1-5', label: 'Weekdays 03:00 UTC' },
];

const HTTP_METHODS: SupportedHttpMethod[] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD', 'TRACE'];

function formatIntervalLabel(minutes: number): string {
  if (minutes < 60) return `Every ${minutes}m`;
  if (minutes === 60) return 'Hourly';
  if (minutes < 1440) return `Every ${Math.round(minutes / 60)}h`;
  if (minutes === 1440) return 'Daily';
  if (minutes === 10080) return 'Weekly';
  return `Every ${Math.round(minutes / 1440)}d`;
}

function formatScopeLabel(scope: VulnScanScope): string {
  if (scope === 'both') return 'WAF + OWASP';
  if (scope === 'waf') return 'WAF Probes';
  return 'OWASP Audit';
}

function formatRelativeTime(iso: string | null): string {
  if (!iso) return 'Never';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return 'N/A';
  const diffMs = dt.getTime() - Date.now();
  const absMin = Math.round(Math.abs(diffMs) / 60000);
  if (absMin < 1) return diffMs >= 0 ? 'Due now' : 'Just now';
  if (absMin < 60) return diffMs >= 0 ? `in ${absMin}m` : `${absMin}m ago`;
  const absHr = Math.round(absMin / 60);
  if (absHr < 48) return diffMs >= 0 ? `in ${absHr}h` : `${absHr}h ago`;
  return dt.toLocaleDateString();
}

function sanitizeCsvCell(val: unknown): string {
  const s = String(val ?? '');
  const guarded = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return `"${guarded.replace(/"/g, '""')}"`;
}

export default function ScheduledScanManager({
  initialTargetUrl,
  initialMethod = 'GET',
  initialParanoiaLevel = 2,
  initialContentType = 'query',
  initialSensitivity = 'balanced',
  openComposerSignal = 0,
  onOpenInLiveScanner,
  onNotify,
  onOpenOwaspMatrix,
}: ScheduledScanManagerProps) {
  const [snapshot, setSnapshot] = useState<SchedulerSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [activeView, setActiveView] = useState<'schedules' | 'trends' | 'history'>('schedules');

  // Operational state
  const [executingJobIds, setExecutingJobIds] = useState<Record<string, boolean>>({});
  const [confirmDeleteJobId, setConfirmDeleteJobId] = useState<string | null>(null);
  const [showAllAlerts, setShowAllAlerts] = useState(false);

  // Composer modal (create or edit)
  const [composerOpen, setComposerOpen] = useState(false);
  const [editingJobId, setEditingJobId] = useState<string | null>(null);
  const [savingJob, setSavingJob] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const [formName, setFormName] = useState('');
  const [formTargetUrl, setFormTargetUrl] = useState(initialTargetUrl || 'http://localhost:3000/api/mock/waf-lab');
  const [formScope, setFormScope] = useState<VulnScanScope>('both');
  const [formScheduleMode, setFormScheduleMode] = useState<VulnScheduleMode>('preset');
  const [formIntervalMinutes, setFormIntervalMinutes] = useState(60);
  const [formCronExpr, setFormCronExpr] = useState('0 */4 * * *');
  const [cronPreview, setCronPreview] = useState<CronPreviewState | null>(null);
  const [formParanoiaLevel, setFormParanoiaLevel] = useState<1 | 2 | 3 | 4>(initialParanoiaLevel);
  const [formMethod, setFormMethod] = useState<SupportedHttpMethod>(initialMethod);
  const [formContentType, setFormContentType] = useState<RequestPlacement>(initialContentType);
  const [formSensitivity, setFormSensitivity] = useState<ScanSensitivity>(initialSensitivity);
  const [formProbeIds, setFormProbeIds] = useState<string[]>([
    'waf-sqli-canary',
    'waf-xss-canary',
    'waf-lfi-canary',
    'waf-rce-canary',
  ]);
  const [formAutoSync, setFormAutoSync] = useState(true);
  const [formAlertMinScore, setFormAlertMinScore] = useState(75);
  const [formAlertOnRegression, setFormAlertOnRegression] = useState(true);
  const [formWebhookEnabled, setFormWebhookEnabled] = useState(false);
  const [formWebhookUrl, setFormWebhookUrl] = useState('');
  const [formWebhookFormat, setFormWebhookFormat] = useState<WebhookFormat>('json');
  const [formRunImmediately, setFormRunImmediately] = useState(true);

  const [testingWebhook, setTestingWebhook] = useState(false);
  const [webhookTestResult, setWebhookTestResult] = useState<{ ok: boolean; message: string } | null>(null);

  // Run Detail modal
  const [selectedRunDetail, setSelectedRunDetail] = useState<ScheduledVulnRunDetail | null>(null);
  const [loadingRunDetail, setLoadingRunDetail] = useState(false);
  const [copiedJson, setCopiedJson] = useState(false);

  // Trends filters
  const [trendJobId, setTrendJobId] = useState<string>('ALL');
  const [trendLimit, setTrendLimit] = useState<number>(20);

  // History filters & inline drift charts
  const [historySearch, setHistorySearch] = useState('');
  const [historyJobFilter, setHistoryJobFilter] = useState<string>('ALL');
  const [historyStatusFilter, setHistoryStatusFilter] = useState<string>('ALL');
  const [historyScopeFilter, setHistoryScopeFilter] = useState<string>('ALL');
  const [historyChartWindow, setHistoryChartWindow] = useState<number>(30);
  const [showHistoryCharts, setShowHistoryCharts] = useState<boolean>(true);

  const autoSyncAttemptedRef = useRef<Set<string>>(new Set());

  const notify = useCallback(
    (msg: string, type: 'success' | 'info' | 'critical' = 'info') => {
      onNotify?.(msg, type);
    },
    [onNotify]
  );

  const syncRunDetailToMatrix = useCallback(
    (detail: ScheduledVulnRunDetail, silent = false) => {
      const payload: ScheduledRunSyncPayload = {
        id: detail.id,
        jobName: detail.jobName,
        targetUrl: detail.targetUrl,
        finishedAt: detail.finishedAt,
        owaspComplianceScore: detail.owaspComplianceScore,
        headerGrade: detail.headerGrade,
        wafBlockRate: detail.wafBlockRate,
        wafProbes: detail.wafProbes,
        owaspChecks: detail.owaspChecks,
        headerAudit: detail.headerAudit,
      };
      const res = syncScheduledRunToOwaspChecklist(payload);
      if (!silent) {
        if (res.updatedCount > 0) {
          notify(
            `Synced ${res.updatedCount} OWASP Matrix control(s) (${res.updatedControls.join(', ')}) from ${detail.jobName}.`,
            'success'
          );
        } else {
          notify('No mappable OWASP controls were present in this run.', 'info');
        }
      }
      return res;
    },
    [notify]
  );

  const fetchSnapshot = useCallback(
    async (quiet = false) => {
      if (!quiet) setLoading(true);
      setLoadError(null);
      try {
        const res = await fetch('/api/vuln-scanner/schedules?runLimit=100&alertLimit=60');
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.error || 'Failed to load scheduled scans.');
        }
        setSnapshot(data as SchedulerSnapshot);

        // Auto-sync any newly completed runs for jobs with autoSyncOwaspMatrix enabled
        const runsToSync = (data.recentRuns as ScheduledVulnRunSummary[])
          .filter(
            (r) =>
              r.autoSyncOwaspMatrix &&
              r.status !== 'error' &&
              !isRunSyncedToOwaspMatrix(r.id) &&
              !autoSyncAttemptedRef.current.has(r.id)
          )
          .slice(0, 3);

        for (const runSummary of runsToSync) {
          autoSyncAttemptedRef.current.add(runSummary.id);
          try {
            const detailRes = await fetch(`/api/vuln-scanner/schedules/runs/${encodeURIComponent(runSummary.id)}`);
            if (detailRes.ok) {
              const detail = (await detailRes.json()) as ScheduledVulnRunDetail;
              syncRunDetailToMatrix(detail, true);
            }
          } catch {
            // non-fatal auto-sync miss
          }
        }
      } catch (err: any) {
        setLoadError(err?.message || 'Unable to load scheduled scans.');
      } finally {
        if (!quiet) setLoading(false);
      }
    },
    [syncRunDetailToMatrix]
  );

  useEffect(() => {
    void fetchSnapshot(false);
    const timer = setInterval(() => {
      void fetchSnapshot(true);
    }, 15000);
    return () => clearInterval(timer);
  }, [fetchSnapshot]);

  // Pre-fill composer when user clicks "Schedule Target" from the Scanner tab
  const lastSignalRef = useRef(openComposerSignal);
  useEffect(() => {
    if (openComposerSignal > 0 && openComposerSignal !== lastSignalRef.current) {
      lastSignalRef.current = openComposerSignal;
      openCreateComposer({
        targetUrl: initialTargetUrl,
        method: initialMethod,
        paranoiaLevel: initialParanoiaLevel,
        contentType: initialContentType,
        sensitivity: initialSensitivity,
      });
    }
  }, [
    openComposerSignal,
    initialTargetUrl,
    initialMethod,
    initialParanoiaLevel,
    initialContentType,
    initialSensitivity,
  ]);

  // Live cron preview validation
  useEffect(() => {
    if (!composerOpen || formScheduleMode !== 'cron') {
      setCronPreview(null);
      return;
    }
    const timer = setTimeout(async () => {
      try {
        const res = await fetch('/api/vuln-scanner/schedules/validate-cron', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ expression: formCronExpr }),
        });
        const data = (await res.json()) as CronPreviewState;
        setCronPreview(data);
      } catch {
        setCronPreview({ valid: false, error: 'Unable to validate cron expression.' });
      }
    }, 250);
    return () => clearTimeout(timer);
  }, [composerOpen, formScheduleMode, formCronExpr]);

  const openCreateComposer = (prefill?: {
    targetUrl?: string;
    name?: string;
    method?: SupportedHttpMethod;
    paranoiaLevel?: 1 | 2 | 3 | 4;
    contentType?: RequestPlacement;
    sensitivity?: ScanSensitivity;
  }) => {
    setEditingJobId(null);
    setFormError(null);
    setWebhookTestResult(null);
    const target = prefill?.targetUrl?.trim() || initialTargetUrl?.trim() || 'http://localhost:3000/api/mock/waf-lab';
    setFormName(prefill?.name || '');
    setFormTargetUrl(target);
    setFormScope('both');
    setFormScheduleMode('preset');
    setFormIntervalMinutes(60);
    setFormCronExpr('0 */4 * * *');
    setFormParanoiaLevel(prefill?.paranoiaLevel ?? initialParanoiaLevel);
    setFormMethod(prefill?.method ?? initialMethod);
    setFormContentType(prefill?.contentType ?? initialContentType);
    setFormSensitivity(prefill?.sensitivity ?? initialSensitivity);
    setFormProbeIds(['waf-sqli-canary', 'waf-xss-canary', 'waf-lfi-canary', 'waf-rce-canary']);
    setFormAutoSync(true);
    setFormAlertMinScore(75);
    setFormAlertOnRegression(true);
    setFormWebhookEnabled(false);
    setFormWebhookUrl('');
    setFormWebhookFormat('json');
    setFormRunImmediately(true);
    setComposerOpen(true);
  };

  const openEditComposer = (job: ScheduledVulnJob) => {
    setEditingJobId(job.id);
    setFormError(null);
    setWebhookTestResult(null);
    setFormName(job.name);
    setFormTargetUrl(job.targetUrl);
    setFormScope(job.scanScope);
    setFormScheduleMode(job.scheduleMode);
    setFormIntervalMinutes(job.intervalMinutes);
    setFormCronExpr(job.cronExpression || '0 */4 * * *');
    setFormParanoiaLevel(job.paranoiaLevel);
    setFormMethod(job.httpMethod);
    setFormContentType(job.contentType);
    setFormSensitivity(job.sensitivity);
    setFormProbeIds(job.probeIds);
    setFormAutoSync(job.autoSyncOwaspMatrix);
    setFormAlertMinScore(job.alertMinComplianceScore);
    setFormAlertOnRegression(job.alertOnRegression);
    setFormWebhookEnabled(job.webhookEnabled);
    setFormWebhookUrl(job.webhookUrl);
    setFormWebhookFormat(job.webhookFormat);
    setFormRunImmediately(false);
    setComposerOpen(true);
  };

  const handleToggleProbe = (probeId: string) => {
    setFormProbeIds((prev) => {
      if (prev.includes(probeId)) {
        if (prev.length === 1) return prev; // keep at least one probe selected
        return prev.filter((id) => id !== probeId);
      }
      return [...prev, probeId];
    });
  };

  const handleTestWebhook = async () => {
    setTestingWebhook(true);
    setWebhookTestResult(null);
    try {
      const res = await fetch('/api/vuln-scanner/schedules/test-webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          webhookUrl: formWebhookUrl,
          webhookFormat: formWebhookFormat,
          jobName: formName || 'Scheduled Vulnerability Check',
          targetUrl: formTargetUrl,
        }),
      });
      const data = await res.json();
      setWebhookTestResult({ ok: Boolean(data.ok), message: data.message || 'Done' });
    } catch (err: any) {
      setWebhookTestResult({ ok: false, message: err?.message || 'Test delivery failed.' });
    } finally {
      setTestingWebhook(false);
    }
  };

  const handleSaveSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);

    if (formScheduleMode === 'cron' && cronPreview && !cronPreview.valid) {
      setFormError(cronPreview.error || 'Please enter a valid 5-field UTC cron expression.');
      return;
    }

    setSavingJob(true);
    try {
      const body = {
        name: formName.trim(),
        targetUrl: formTargetUrl.trim(),
        scanScope: formScope,
        scheduleMode: formScheduleMode,
        intervalMinutes: formIntervalMinutes,
        cronExpression: formScheduleMode === 'cron' ? formCronExpr.trim() : undefined,
        paranoiaLevel: formParanoiaLevel,
        httpMethod: formMethod,
        contentType: formContentType,
        sensitivity: formSensitivity,
        probeIds: formProbeIds,
        autoSyncOwaspMatrix: formAutoSync,
        alertMinComplianceScore: formAlertMinScore,
        alertOnRegression: formAlertOnRegression,
        webhookEnabled: formWebhookEnabled,
        webhookUrl: formWebhookUrl.trim(),
        webhookFormat: formWebhookFormat,
        runImmediately: !editingJobId && formRunImmediately,
      };

      const url = editingJobId
        ? `/api/vuln-scanner/schedules/${encodeURIComponent(editingJobId)}`
        : '/api/vuln-scanner/schedules';
      const method = editingJobId ? 'PATCH' : 'POST';

      const res = await fetch(url, {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to save schedule.');
      }

      if (!editingJobId && data.initialRun && formAutoSync) {
        syncRunDetailToMatrix(data.initialRun as ScheduledVulnRunDetail, false);
      } else {
        notify(editingJobId ? 'Updated scheduled scan configuration.' : 'Created automated scan schedule.', 'success');
      }

      setComposerOpen(false);
      await fetchSnapshot(true);
    } catch (err: any) {
      setFormError(err?.message || 'Failed to save schedule.');
    } finally {
      setSavingJob(false);
    }
  };

  const handleToggleStatus = async (job: ScheduledVulnJob) => {
    const nextStatus = job.status === 'active' ? 'paused' : 'active';
    try {
      const res = await fetch(`/api/vuln-scanner/schedules/${encodeURIComponent(job.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: nextStatus }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to toggle status.');
      notify(`${job.name} is now ${nextStatus}.`, 'info');
      await fetchSnapshot(true);
    } catch (err: any) {
      notify(err?.message || 'Unable to update schedule status.', 'critical');
    }
  };

  const handleRunNow = async (job: ScheduledVulnJob) => {
    setExecutingJobIds((prev) => ({ ...prev, [job.id]: true }));
    try {
      const res = await fetch(`/api/vuln-scanner/schedules/${encodeURIComponent(job.id)}/run`, {
        method: 'POST',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Execution failed.');
      const runDetail = data.run as ScheduledVulnRunDetail;
      if (job.autoSyncOwaspMatrix && runDetail && runDetail.status !== 'error') {
        syncRunDetailToMatrix(runDetail, false);
      } else {
        notify(
          runDetail.regressionDetected
            ? `Regression detected on ${job.name}: ${runDetail.driftReasons[0] || 'posture degraded'}`
            : `Completed scan for ${job.name}.`,
          runDetail.regressionDetected ? 'critical' : 'success'
        );
      }
      await fetchSnapshot(true);
    } catch (err: any) {
      notify(err?.message || 'Failed to run scheduled scan.', 'critical');
    } finally {
      setExecutingJobIds((prev) => ({ ...prev, [job.id]: false }));
    }
  };

  const handlePromoteBaseline = async (jobId: string, runId?: string) => {
    try {
      const res = await fetch(`/api/vuln-scanner/schedules/${encodeURIComponent(jobId)}/baseline`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(runId ? { runId } : {}),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Could not set baseline.');
      notify('Updated pinned baseline snapshot.', 'success');
      await fetchSnapshot(true);
    } catch (err: any) {
      notify(err?.message || 'Unable to update baseline.', 'critical');
    }
  };

  const handleDeleteJob = async (jobId: string) => {
    try {
      const res = await fetch(`/api/vuln-scanner/schedules/${encodeURIComponent(jobId)}`, {
        method: 'DELETE',
      });
      if (!res.ok) {
        const data = await res.json();
        throw new Error(data.error || 'Failed to delete schedule.');
      }
      setConfirmDeleteJobId(null);
      notify('Deleted scheduled scan job.', 'info');
      await fetchSnapshot(true);
    } catch (err: any) {
      notify(err?.message || 'Unable to delete schedule.', 'critical');
    }
  };

  const handleOpenRunDetail = async (runId: string) => {
    setLoadingRunDetail(true);
    try {
      const res = await fetch(`/api/vuln-scanner/schedules/runs/${encodeURIComponent(runId)}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Could not load run details.');
      setSelectedRunDetail(data as ScheduledVulnRunDetail);
    } catch (err: any) {
      notify(err?.message || 'Failed to load run details.', 'critical');
    } finally {
      setLoadingRunDetail(false);
    }
  };

  const handleDeleteRun = async (runId: string) => {
    try {
      const res = await fetch(`/api/vuln-scanner/schedules/runs/${encodeURIComponent(runId)}`, {
        method: 'DELETE',
      });
      if (!res.ok) throw new Error('Failed to delete run record.');
      if (selectedRunDetail?.id === runId) setSelectedRunDetail(null);
      await fetchSnapshot(true);
    } catch (err: any) {
      notify(err?.message || 'Could not delete run record.', 'critical');
    }
  };

  const handleAckAlert = async (alertId: string, acknowledged = true) => {
    try {
      const res = await fetch(`/api/vuln-scanner/schedules/alerts/${encodeURIComponent(alertId)}/ack`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ acknowledged }),
      });
      if (!res.ok) throw new Error('Failed to update alert.');
      await fetchSnapshot(true);
    } catch (err: any) {
      notify(err?.message || 'Unable to update alert.', 'critical');
    }
  };

  const handleAckAllAlerts = async () => {
    try {
      const res = await fetch('/api/vuln-scanner/schedules/alerts/ack-all', { method: 'POST' });
      if (!res.ok) throw new Error('Failed to acknowledge alerts.');
      notify('Acknowledged all open regression alerts.', 'info');
      await fetchSnapshot(true);
    } catch (err: any) {
      notify(err?.message || 'Unable to acknowledge alerts.', 'critical');
    }
  };

  const handleSyncRunById = async (runId: string) => {
    try {
      const res = await fetch(`/api/vuln-scanner/schedules/runs/${encodeURIComponent(runId)}`);
      if (!res.ok) throw new Error('Failed to load run details for sync.');
      const detail = (await res.json()) as ScheduledVulnRunDetail;
      syncRunDetailToMatrix(detail, false);
    } catch (err: any) {
      notify(err?.message || 'Failed to sync run to OWASP Matrix.', 'critical');
    }
  };

  const jobs = snapshot?.jobs || [];
  const recentRuns = snapshot?.recentRuns || [];
  const alerts = snapshot?.alerts || [];
  const availableProbes = snapshot?.availableProbes || [];

  const visibleAlerts = useMemo(
    () => (showAllAlerts ? alerts : alerts.filter((a) => !a.acknowledged)),
    [alerts, showAllAlerts]
  );

  const filteredRuns = useMemo(() => {
    const q = historySearch.trim().toLowerCase();
    return recentRuns.filter((r) => {
      if (historyJobFilter !== 'ALL' && r.jobId !== historyJobFilter) return false;
      if (historyStatusFilter !== 'ALL' && r.status !== historyStatusFilter) return false;
      if (historyScopeFilter !== 'ALL' && r.scanScope !== historyScopeFilter) return false;
      if (!q) return true;
      return (
        r.jobName.toLowerCase().includes(q) ||
        r.targetUrl.toLowerCase().includes(q) ||
        r.driftReasons.some((d) => d.toLowerCase().includes(q))
      );
    });
  }, [recentRuns, historySearch, historyJobFilter, historyStatusFilter, historyScopeFilter]);

  const historyDriftSeries = useMemo(() => {
    const chronological = filteredRuns.slice(0, historyChartWindow).reverse();
    let cumulativeRegressions = 0;

    return chronological.map((r, idx) => {
      const dt = new Date(r.finishedAt);
      const label = `${dt.getMonth() + 1}/${dt.getDate()} ${String(dt.getHours()).padStart(2, '0')}:${String(
        dt.getMinutes()
      ).padStart(2, '0')}`;
      const isRegression = r.regressionDetected || r.status === 'regression' || r.status === 'error';
      if (isRegression) cumulativeRegressions += 1;

      const scoreDelta =
        r.scoreDelta !== null
          ? r.scoreDelta
          : r.owaspComplianceScore !== null
          ? 0
          : null;

      const wafRateDelta =
        r.wafRateDelta !== null
          ? r.wafRateDelta
          : r.wafBlockRate !== null
          ? 0
          : null;

      const driftSignals =
        r.driftReasons.length > 0
          ? r.driftReasons.length
          : r.executionsDetected > 0
          ? r.executionsDetected
          : isRegression
          ? 1
          : 0;

      return {
        index: idx + 1,
        runId: r.id,
        label,
        fullTimestamp: dt.toLocaleString(),
        jobName: r.jobName,
        targetUrl: r.targetUrl,
        status: r.status,
        regressionDetected: isRegression,
        scoreDelta,
        wafRateDelta,
        owaspComplianceScore: r.owaspComplianceScore,
        wafBlockRate: r.wafBlockRate,
        headerGrade: r.headerGrade,
        executionsDetected: r.executionsDetected,
        driftSignals,
        cumulativeRegressions,
        topDriftReason: r.driftReasons[0] || (r.status === 'error' ? 'Target unreachable' : 'On baseline'),
      };
    });
  }, [filteredRuns, historyChartWindow]);

  const historyDriftStats = useMemo(() => {
    const total = historyDriftSeries.length;
    const regressionCount = historyDriftSeries.filter((p) => p.regressionDetected).length;
    const regressionRate = total > 0 ? Math.round((regressionCount / total) * 100) : 0;

    const scoreDeltas = historyDriftSeries
      .map((p) => p.scoreDelta)
      .filter((v): v is number => v !== null);
    const worstScoreDelta = scoreDeltas.length > 0 ? Math.min(...scoreDeltas) : null;

    const wafDeltas = historyDriftSeries
      .map((p) => p.wafRateDelta)
      .filter((v): v is number => v !== null);
    const worstWafDelta = wafDeltas.length > 0 ? Math.min(...wafDeltas) : null;

    const totalExecutions = historyDriftSeries.reduce((acc, p) => acc + p.executionsDetected, 0);
    const selectedJob = historyJobFilter !== 'ALL' ? jobs.find((j) => j.id === historyJobFilter) || null : null;

    return {
      total,
      regressionCount,
      regressionRate,
      worstScoreDelta,
      worstWafDelta,
      totalExecutions,
      selectedBaseline: selectedJob?.baselineSnapshot || null,
    };
  }, [historyDriftSeries, historyJobFilter, jobs]);

  const trendChartData = useMemo(() => {
    const scoped = recentRuns
      .filter((r) => trendJobId === 'ALL' || r.jobId === trendJobId)
      .slice(0, trendLimit)
      .reverse();

    return scoped.map((r) => {
      const dt = new Date(r.finishedAt);
      const label = `${dt.getMonth() + 1}/${dt.getDate()} ${String(dt.getHours()).padStart(2, '0')}:${String(
        dt.getMinutes()
      ).padStart(2, '0')}`;
      return {
        label,
        jobName: r.jobName,
        complianceScore: r.owaspComplianceScore,
        wafBlockRate: r.wafBlockRate,
        avgLatencyMs: r.avgLatencyMs,
        status: r.status,
      };
    });
  }, [recentRuns, trendJobId, trendLimit]);

  const exportHistoryCsv = () => {
    const headers = [
      'Finished At',
      'Schedule',
      'Target URL',
      'Scope',
      'Trigger',
      'Status',
      'OWASP Score',
      'Header Grade',
      'WAF Block Rate %',
      'Executions Detected',
      'Avg Latency ms',
      'Score Delta',
      'Drift Reasons',
      'Webhook Status',
    ];
    const rows = filteredRuns.map((r) =>
      [
        r.finishedAt,
        r.jobName,
        r.targetUrl,
        formatScopeLabel(r.scanScope),
        r.triggerType,
        r.status,
        r.owaspComplianceScore ?? '',
        r.headerGrade ?? '',
        r.wafBlockRate ?? '',
        r.executionsDetected,
        r.avgLatencyMs,
        r.scoreDelta ?? '',
        r.driftReasons.join('; '),
        r.webhookStatus ?? '',
      ]
        .map(sanitizeCsvCell)
        .join(',')
    );
    const csv = [headers.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `vuln-scheduler-history-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportHistoryJson = () => {
    const blob = new Blob([JSON.stringify(filteredRuns, null, 2)], {
      type: 'application/json;charset=utf-8;',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `vuln-scheduler-history-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportHistoryPdf = () => {
    const doc = new jsPDF({ unit: 'pt', format: 'a4' });
    let y = 44;
    doc.setFontSize(16);
    doc.text('Automated Vulnerability & WAF Sensitivity Report', 40, y);
    y += 18;
    doc.setFontSize(9);
    doc.setTextColor(100);
    doc.text(
      `Generated ${new Date().toLocaleString()} · Active Schedules: ${snapshot?.stats.activeJobs ?? 0}/${
        snapshot?.stats.totalJobs ?? 0
      } · Total Runs: ${filteredRuns.length}`,
      40,
      y
    );
    y += 22;

    doc.setTextColor(20);
    doc.setFontSize(11);
    doc.text('Recent Scheduled Runs', 40, y);
    y += 14;
    doc.setFontSize(8.5);

    for (const r of filteredRuns.slice(0, 35)) {
      if (y > 760) {
        doc.addPage();
        y = 44;
      }
      const line = `${new Date(r.finishedAt).toLocaleString()} | ${r.jobName} | ${formatScopeLabel(
        r.scanScope
      )} | ${r.status.toUpperCase()} | OWASP: ${r.owaspComplianceScore ?? 'N/A'} | WAF: ${
        r.wafBlockRate !== null ? `${r.wafBlockRate}%` : 'N/A'
      }`;
      doc.text(line.slice(0, 115), 40, y);
      y += 13;
      if (r.driftReasons.length > 0) {
        doc.setTextColor(180, 30, 30);
        doc.text(`   Drift: ${r.driftReasons.join(' ; ').slice(0, 108)}`, 40, y);
        doc.setTextColor(20);
        y += 12;
      }
    }

    doc.save(`vuln-scheduler-report-${Date.now()}.pdf`);
  };

  return (
    <div className="space-y-6">
      {/* Top Action Header & KPI Summary Strip */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <h3 className="text-lg font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <Clock size={18} className="text-purple-500" />
              Automated WAF & OWASP Scan Scheduler
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 max-w-2xl">
              Background server daemon running live CRS v4.x WAF probes and OWASP Top 10 security audits with baseline drift detection, webhook alerts, and automatic OWASP Matrix synchronization.
            </p>
          </div>

          <div className="flex items-center gap-2 shrink-0 flex-wrap">
            <button
              type="button"
              onClick={() => void fetchSnapshot(false)}
              className="px-3 py-2 text-xs font-medium text-zinc-700 dark:text-zinc-300 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
              Refresh
            </button>
            <button
              type="button"
              onClick={() => openCreateComposer()}
              className="px-4 py-2 text-xs font-semibold text-white bg-purple-600 hover:bg-purple-500 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Plus size={14} />
              New Schedule
            </button>
          </div>
        </div>

        {/* Single-Elevation KPI Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 pt-4 border-t border-zinc-200 dark:border-zinc-800">
          <div className="space-y-1">
            <div className="text-xs text-zinc-500 dark:text-zinc-400">Active Schedules</div>
            <div className="text-xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
              {snapshot?.stats.activeJobs ?? 0}
              <span className="text-xs font-normal text-zinc-500 ml-1.5">
                / {snapshot?.stats.totalJobs ?? 0} total
              </span>
            </div>
          </div>

          <div className="space-y-1">
            <div className="text-xs text-zinc-500 dark:text-zinc-400">Completed Runs</div>
            <div className="text-xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
              {snapshot?.stats.totalRuns ?? 0}
            </div>
          </div>

          <div className="space-y-1">
            <div className="text-xs text-zinc-500 dark:text-zinc-400">Open Drift Alerts</div>
            <div
              className={`text-xl font-bold font-mono tabular-nums ${
                (snapshot?.stats.unacknowledgedAlerts ?? 0) > 0
                  ? 'text-red-600 dark:text-red-400'
                  : 'text-emerald-600 dark:text-emerald-400'
              }`}
            >
              {snapshot?.stats.unacknowledgedAlerts ?? 0}
              <span className="text-xs font-normal text-zinc-500 ml-1.5">
                {(snapshot?.stats.unacknowledgedAlerts ?? 0) > 0 ? 'needs review' : 'nominal'}
              </span>
            </div>
          </div>

          <div className="space-y-1">
            <div className="text-xs text-zinc-500 dark:text-zinc-400">Avg OWASP / WAF Block</div>
            <div className="text-xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
              {snapshot?.stats.avgComplianceScore !== null && snapshot?.stats.avgComplianceScore !== undefined
                ? `${snapshot.stats.avgComplianceScore}`
                : '—'}
              <span className="text-xs font-normal text-zinc-500 mx-1">/</span>
              {snapshot?.stats.avgWafBlockRate !== null && snapshot?.stats.avgWafBlockRate !== undefined
                ? `${snapshot.stats.avgWafBlockRate}%`
                : '—'}
            </div>
          </div>
        </div>

        {/* Segmented Sub-View Switcher */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-4 border-t border-zinc-200 dark:border-zinc-800">
          <div className="inline-flex items-center gap-1 p-1 bg-zinc-100 dark:bg-zinc-800/80 rounded-lg self-start">
            {(
              [
                {
                  id: 'schedules',
                  label: `Schedules & Alerts${
                    (snapshot?.stats.unacknowledgedAlerts ?? 0) > 0
                      ? ` (${snapshot?.stats.unacknowledgedAlerts})`
                      : ''
                  }`,
                  icon: Calendar,
                },
                { id: 'trends', label: 'Trends & Analytics', icon: Activity },
                { id: 'history', label: `Run History (${recentRuns.length})`, icon: FileText },
              ] as const
            ).map((tab) => {
              const Icon = tab.icon;
              const active = activeView === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveView(tab.id)}
                  className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
                  }`}
                >
                  <Icon size={13} />
                  {tab.label}
                </button>
              );
            })}
          </div>

          {onOpenOwaspMatrix && (
            <button
              type="button"
              onClick={onOpenOwaspMatrix}
              className="text-xs font-medium text-purple-600 dark:text-purple-400 hover:underline inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <ClipboardCheck size={13} />
              View OWASP Matrix Checklist
            </button>
          )}
        </div>
      </div>

      {/* Error State */}
      {loadError && (
        <div className="bg-red-50 dark:bg-red-950/30 border border-red-200 dark:border-red-900/60 rounded-xl p-4 text-xs text-red-700 dark:text-red-300 flex items-center justify-between gap-3">
          <span>{loadError}</span>
          <button
            type="button"
            onClick={() => void fetchSnapshot(false)}
            className="px-3 py-1.5 bg-red-600 text-white rounded-lg font-semibold whitespace-nowrap shrink-0"
          >
            Retry
          </button>
        </div>
      )}

      {/* VIEW 1: SCHEDULES & ALERTS */}
      {activeView === 'schedules' && (
        <div className="space-y-6">
          {/* Scheduled Jobs Table */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
            <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800 pb-3">
              <div>
                <h4 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">Configured Schedules</h4>
                <p className="text-xs text-zinc-500 dark:text-zinc-400">
                  Evaluated every 30s on the server even when this dashboard tab is closed.
                </p>
              </div>
              <span className="text-xs font-mono tabular-nums text-zinc-500">{jobs.length} configured</span>
            </div>

            {loading && !snapshot ? (
              <div className="space-y-3 py-2">
                {[1, 2, 3].map((row) => (
                  <div
                    key={row}
                    className="h-11 rounded-lg bg-zinc-100 dark:bg-zinc-800/70 animate-pulse"
                  />
                ))}
              </div>
            ) : jobs.length === 0 ? (
              <div className="py-10 text-center space-y-3">
                <p className="text-sm font-semibold text-zinc-800 dark:text-zinc-200">
                  No automated vulnerability schedules yet
                </p>
                <p className="text-xs text-zinc-500 dark:text-zinc-400 max-w-md mx-auto">
                  Create your first recurring WAF sensitivity and OWASP audit job to track posture drift, trigger alerts, and keep your OWASP Matrix synchronized automatically.
                </p>
                <div className="flex items-center justify-center gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => openCreateComposer()}
                    className="px-4 py-2 text-xs font-semibold text-white bg-purple-600 hover:bg-purple-500 rounded-lg inline-flex items-center gap-1.5"
                  >
                    <Plus size={14} />
                    Create First Schedule
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      openCreateComposer({
                        name: 'Local WAF Lab Hourly Audit',
                        targetUrl: 'http://localhost:3000/api/mock/waf-lab',
                      })
                    }
                    className="px-4 py-2 text-xs font-medium text-zinc-700 dark:text-zinc-300 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 rounded-lg"
                  >
                    Use Built-In WAF Lab Template
                  </button>
                </div>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400">
                      <th className="pb-2.5 pr-3 font-semibold">Schedule & Target</th>
                      <th className="pb-2.5 pr-3 font-semibold">Scope & Profile</th>
                      <th className="pb-2.5 pr-3 font-semibold">Cadence & Next Run</th>
                      <th className="pb-2.5 pr-3 font-semibold text-right">Latest Posture</th>
                      <th className="pb-2.5 pr-3 font-semibold text-right">Baseline Drift</th>
                      <th className="pb-2.5 pr-3 font-semibold">State</th>
                      <th className="pb-2.5 font-semibold text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                    {jobs.map((job) => {
                      const isRunning = job.running || Boolean(executingJobIds[job.id]);
                      const hasDrift =
                        (job.lastScoreDelta !== null && job.lastScoreDelta <= -5) ||
                        (job.lastWafRateDelta !== null && job.lastWafRateDelta <= -10) ||
                        job.lastStatus === 'regression';
                      return (
                        <tr
                          key={job.id}
                          className="hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors"
                        >
                          <td className="py-3 pr-3">
                            <div className="font-semibold text-zinc-900 dark:text-zinc-100">{job.name}</div>
                            <div className="font-mono text-[11px] text-zinc-500 truncate max-w-xs">
                              {job.targetUrl}
                            </div>
                            <div className="text-[11px] text-zinc-400 mt-0.5 flex items-center gap-1.5">
                              <span>{job.runCount} runs</span>
                              {job.autoSyncOwaspMatrix && (
                                <>
                                  <span>·</span>
                                  <span>OWASP sync</span>
                                </>
                              )}
                              {job.webhookEnabled && (
                                <>
                                  <span>·</span>
                                  <span>Webhook ({job.webhookFormat})</span>
                                </>
                              )}
                            </div>
                          </td>

                          <td className="py-3 pr-3 whitespace-nowrap">
                            <div className="font-medium text-zinc-800 dark:text-zinc-200">
                              {formatScopeLabel(job.scanScope)}
                            </div>
                            <div className="text-[11px] text-zinc-500 font-mono">
                              PL{job.paranoiaLevel} · {job.httpMethod} · {job.probeIds.length} probes
                            </div>
                          </td>

                          <td className="py-3 pr-3 whitespace-nowrap">
                            <div className="font-medium text-zinc-800 dark:text-zinc-200">
                              {job.scheduleMode === 'cron'
                                ? job.cronDescription || job.cronExpression
                                : formatIntervalLabel(job.intervalMinutes)}
                            </div>
                            <div className="text-[11px] text-zinc-500 font-mono tabular-nums">
                              Next: {job.status === 'active' ? formatRelativeTime(job.nextRunAt) : 'Paused'}
                              {job.lastRunAt ? ` · Last: ${formatRelativeTime(job.lastRunAt)}` : ''}
                            </div>
                          </td>

                          <td className="py-3 pr-3 text-right font-mono tabular-nums whitespace-nowrap">
                            {job.lastStatus === 'error' ? (
                              <span className="text-red-600 dark:text-red-400 font-semibold">Unreachable</span>
                            ) : job.lastRunAt ? (
                              <div className="space-y-0.5">
                                <div className="text-zinc-900 dark:text-zinc-100 font-semibold">
                                  {job.lastComplianceScore !== null ? `OWASP ${job.lastComplianceScore}` : 'OWASP —'}
                                  {job.lastHeaderGrade ? ` (${job.lastHeaderGrade})` : ''}
                                </div>
                                <div className="text-[11px] text-zinc-500">
                                  {job.lastWafBlockRate !== null ? `WAF ${job.lastWafBlockRate}% blocked` : 'WAF —'}
                                </div>
                              </div>
                            ) : (
                              <span className="text-zinc-400">Pending</span>
                            )}
                          </td>

                          <td className="py-3 pr-3 text-right font-mono tabular-nums whitespace-nowrap">
                            {!job.baselineSnapshot ? (
                              <span className="text-zinc-400">No baseline</span>
                            ) : hasDrift ? (
                              <div className="text-red-600 dark:text-red-400 font-semibold">
                                {job.lastScoreDelta !== null && job.lastScoreDelta !== 0
                                  ? `${job.lastScoreDelta > 0 ? '+' : ''}${job.lastScoreDelta} pts`
                                  : job.lastWafRateDelta !== null && job.lastWafRateDelta !== 0
                                  ? `${job.lastWafRateDelta > 0 ? '+' : ''}${job.lastWafRateDelta}% WAF`
                                  : 'Drift'}
                              </div>
                            ) : (
                              <span className="text-emerald-600 dark:text-emerald-400 font-medium">
                                {job.lastScoreDelta !== null && job.lastScoreDelta > 0
                                  ? `+${job.lastScoreDelta} pts`
                                  : 'On baseline'}
                              </span>
                            )}
                          </td>

                          <td className="py-3 pr-3 whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => void handleToggleStatus(job)}
                              className={`px-2.5 py-1 rounded-md text-xs font-medium inline-flex items-center gap-1 transition-colors ${
                                job.status === 'active'
                                  ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-700 dark:text-emerald-400 hover:bg-emerald-100 dark:hover:bg-emerald-950/70'
                                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200 dark:hover:bg-zinc-700'
                              }`}
                            >
                              {job.status === 'active' ? <Pause size={11} /> : <Play size={11} />}
                              {job.status === 'active' ? 'Active' : 'Paused'}
                            </button>
                          </td>

                          <td className="py-3 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => void handleRunNow(job)}
                                disabled={isRunning}
                                className="px-2.5 py-1 bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white rounded-md text-xs font-semibold inline-flex items-center gap-1 transition-colors"
                              >
                                {isRunning ? <RefreshCw size={11} className="animate-spin" /> : <Play size={11} />}
                                {isRunning ? 'Running' : 'Run Now'}
                              </button>
                              <button
                                type="button"
                                onClick={() => openEditComposer(job)}
                                title="Edit schedule"
                                className="p-1.5 text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 rounded-md hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
                              >
                                <Pencil size={13} />
                              </button>
                              <button
                                type="button"
                                onClick={() => void handlePromoteBaseline(job.id)}
                                disabled={job.runCount === 0}
                                title="Pin latest clean run as baseline"
                                className="p-1.5 text-zinc-500 hover:text-emerald-600 dark:hover:text-emerald-400 disabled:opacity-40 rounded-md hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
                              >
                                <BookmarkCheck size={13} />
                              </button>
                              {confirmDeleteJobId === job.id ? (
                                <div className="inline-flex items-center gap-1 pl-1">
                                  <button
                                    type="button"
                                    onClick={() => void handleDeleteJob(job.id)}
                                    className="px-2 py-1 text-[11px] font-semibold bg-red-600 text-white rounded-md"
                                  >
                                    Confirm
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setConfirmDeleteJobId(null)}
                                    className="px-2 py-1 text-[11px] text-zinc-600 dark:text-zinc-300 bg-zinc-100 dark:bg-zinc-800 rounded-md"
                                  >
                                    Cancel
                                  </button>
                                </div>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => setConfirmDeleteJobId(job.id)}
                                  title="Delete schedule"
                                  className="p-1.5 text-zinc-400 hover:text-red-600 dark:hover:text-red-400 rounded-md hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
                                >
                                  <Trash2 size={13} />
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Baseline Drift & Regression Alerts Feed */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-zinc-200 dark:border-zinc-800 pb-3">
              <div>
                <h4 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  <TrendingDown size={15} className="text-amber-500" />
                  Baseline Drift & Regression Alerts
                </h4>
                <p className="text-xs text-zinc-500 dark:text-zinc-400">
                  Triggered when OWASP compliance drops, WAF block rate degrades, header grades fall, or diagnostic executions occur.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <div className="inline-flex items-center gap-1 p-0.5 bg-zinc-100 dark:bg-zinc-800 rounded-lg text-xs">
                  <button
                    type="button"
                    onClick={() => setShowAllAlerts(false)}
                    className={`px-2.5 py-1 rounded-md font-medium whitespace-nowrap ${
                      !showAllAlerts
                        ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                        : 'text-zinc-500 dark:text-zinc-400'
                    }`}
                  >
                    Open ({snapshot?.stats.unacknowledgedAlerts ?? 0})
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowAllAlerts(true)}
                    className={`px-2.5 py-1 rounded-md font-medium whitespace-nowrap ${
                      showAllAlerts
                        ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                        : 'text-zinc-500 dark:text-zinc-400'
                    }`}
                  >
                    All ({alerts.length})
                  </button>
                </div>

                {(snapshot?.stats.unacknowledgedAlerts ?? 0) > 0 && (
                  <button
                    type="button"
                    onClick={() => void handleAckAllAlerts()}
                    className="px-3 py-1.5 text-xs font-medium text-zinc-700 dark:text-zinc-300 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 rounded-lg whitespace-nowrap shrink-0"
                  >
                    Acknowledge All
                  </button>
                )}
              </div>
            </div>

            {visibleAlerts.length === 0 ? (
              <div className="py-6 text-center text-xs text-zinc-500 dark:text-zinc-400">
                No {showAllAlerts ? '' : 'open '}regression alerts. Scheduled targets are currently matching their pinned baselines.
              </div>
            ) : (
              <div className="divide-y divide-zinc-100 dark:divide-zinc-800">
                {visibleAlerts.map((alert) => {
                  const sevText =
                    alert.severity === 'Critical'
                      ? 'text-red-600 dark:text-red-400'
                      : alert.severity === 'High'
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-zinc-600 dark:text-zinc-400';
                  return (
                    <div
                      key={alert.id}
                      className="py-3.5 flex flex-col lg:flex-row lg:items-start justify-between gap-3"
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex items-center gap-2 text-xs">
                          <span className={`font-bold ${sevText}`}>{alert.severity}</span>
                          <span className="text-zinc-400">·</span>
                          <span className="font-semibold text-zinc-900 dark:text-zinc-100">{alert.title}</span>
                          <span className="text-zinc-400">·</span>
                          <span className="font-mono text-[11px] text-zinc-500 tabular-nums">
                            {new Date(alert.createdAt).toLocaleString()}
                          </span>
                        </div>
                        <div className="text-xs text-zinc-600 dark:text-zinc-300">{alert.summary}</div>
                        {alert.metricChanges.length > 1 && (
                          <ul className="text-[11px] text-zinc-500 dark:text-zinc-400 space-y-0.5 pl-4 list-disc">
                            {alert.metricChanges.slice(1).map((change, idx) => (
                              <li key={idx}>{change}</li>
                            ))}
                          </ul>
                        )}
                        <div className="text-[11px] font-mono text-zinc-400 truncate">{alert.targetUrl}</div>
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0 flex-wrap">
                        <button
                          type="button"
                          onClick={() => void handleOpenRunDetail(alert.runId)}
                          className="px-2.5 py-1 text-xs font-medium text-zinc-700 dark:text-zinc-300 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 rounded-md inline-flex items-center gap-1"
                        >
                          <Eye size={12} />
                          Inspect
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleSyncRunById(alert.runId)}
                          className="px-2.5 py-1 text-xs font-medium text-zinc-700 dark:text-zinc-300 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 rounded-md inline-flex items-center gap-1"
                        >
                          <ClipboardCheck size={12} />
                          Sync Matrix
                        </button>
                        {onOpenInLiveScanner && (
                          <button
                            type="button"
                            onClick={() => onOpenInLiveScanner({ targetUrl: alert.targetUrl })}
                            className="px-2.5 py-1 text-xs font-medium text-zinc-700 dark:text-zinc-300 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 rounded-md inline-flex items-center gap-1"
                          >
                            <ExternalLink size={12} />
                            Re-Test
                          </button>
                        )}
                        {!alert.acknowledged ? (
                          <button
                            type="button"
                            onClick={() => void handleAckAlert(alert.id, true)}
                            className="px-2.5 py-1 text-xs font-semibold text-emerald-700 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-950/40 hover:bg-emerald-100 dark:hover:bg-emerald-950/70 rounded-md inline-flex items-center gap-1"
                          >
                            <Check size={12} />
                            Acknowledge
                          </button>
                        ) : (
                          <span className="text-[11px] text-zinc-400 px-2">Acknowledged</span>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}

      {/* VIEW 2: TRENDS & ANALYTICS */}
      {activeView === 'trends' && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-6">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-zinc-200 dark:border-zinc-800 pb-4">
            <div>
              <h4 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">
                Security Posture & WAF Sensitivity Trends
              </h4>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Track OWASP compliance scores, WAF block rates, and average probe latency across recurring runs.
              </p>
            </div>
            <div className="flex items-center gap-2 flex-wrap">
              <select
                value={trendJobId}
                onChange={(e) => setTrendJobId(e.target.value)}
                className="px-2.5 py-1.5 text-xs bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg text-zinc-800 dark:text-zinc-200"
              >
                <option value="ALL">All Schedules</option>
                {jobs.map((j) => (
                  <option key={j.id} value={j.id}>
                    {j.name}
                  </option>
                ))}
              </select>

              <div className="inline-flex items-center gap-1 p-0.5 bg-zinc-100 dark:bg-zinc-800 rounded-lg text-xs">
                {[10, 30, 100].map((lim) => (
                  <button
                    key={lim}
                    type="button"
                    onClick={() => setTrendLimit(lim)}
                    className={`px-2.5 py-1 rounded-md font-medium ${
                      trendLimit === lim
                        ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                        : 'text-zinc-500 dark:text-zinc-400'
                    }`}
                  >
                    {lim === 100 ? 'All' : `Last ${lim}`}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {trendChartData.length === 0 ? (
            <div className="py-12 text-center text-xs text-zinc-500 dark:text-zinc-400">
              No completed runs available yet for this selection. Run a scheduled scan to populate trend lines.
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="space-y-2">
                <div className="text-xs font-semibold text-zinc-700 dark:text-zinc-300">
                  OWASP Compliance Score & WAF Block Rate (%)
                </div>
                <div className="h-72 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={trendChartData} margin={{ top: 10, right: 16, left: -12, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#52525b" opacity={0.2} />
                      <XAxis dataKey="label" tick={{ fontSize: 11, fill: '#71717a' }} />
                      <YAxis domain={[0, 100]} tick={{ fontSize: 11, fill: '#71717a' }} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#18181b',
                          borderColor: '#3f3f46',
                          borderRadius: '8px',
                          fontSize: '12px',
                          color: '#f4f4f5',
                        }}
                      />
                      <Legend wrapperStyle={{ fontSize: '12px' }} />
                      <Line
                        type="monotone"
                        dataKey="complianceScore"
                        name="OWASP Score"
                        stroke="#7c3aed"
                        strokeWidth={2}
                        dot={{ r: 3 }}
                        connectNulls
                      />
                      <Line
                        type="monotone"
                        dataKey="wafBlockRate"
                        name="WAF Block %"
                        stroke="#16a34a"
                        strokeWidth={2}
                        dot={{ r: 3 }}
                        connectNulls
                      />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="space-y-2">
                <div className="text-xs font-semibold text-zinc-700 dark:text-zinc-300">
                  Average Probe & Audit Latency (ms)
                </div>
                <div className="h-72 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={trendChartData} margin={{ top: 10, right: 16, left: -8, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#52525b" opacity={0.2} />
                      <XAxis dataKey="label" tick={{ fontSize: 11, fill: '#71717a' }} />
                      <YAxis tick={{ fontSize: 11, fill: '#71717a' }} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#18181b',
                          borderColor: '#3f3f46',
                          borderRadius: '8px',
                          fontSize: '12px',
                          color: '#f4f4f5',
                        }}
                      />
                      <Legend wrapperStyle={{ fontSize: '12px' }} />
                      <Line
                        type="monotone"
                        dataKey="avgLatencyMs"
                        name="Avg Latency (ms)"
                        stroke="#d97706"
                        strokeWidth={2}
                        dot={{ r: 3 }}
                      />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* VIEW 3: RUN HISTORY & EXPORTS */}
      {activeView === 'history' && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 border-b border-zinc-200 dark:border-zinc-800 pb-4">
            <div>
              <h4 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">
                Scheduled Execution History
              </h4>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Inspect per-probe verdicts, CRS anomaly scores, OWASP audit findings, and export compliance reports.
              </p>
            </div>
            <div className="flex items-center gap-2 flex-wrap">
              <button
                type="button"
                onClick={exportHistoryCsv}
                disabled={filteredRuns.length === 0}
                className="px-3 py-1.5 text-xs font-medium text-zinc-700 dark:text-zinc-300 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 disabled:opacity-40 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <Download size={13} />
                Export CSV
              </button>
              <button
                type="button"
                onClick={exportHistoryJson}
                disabled={filteredRuns.length === 0}
                className="px-3 py-1.5 text-xs font-medium text-zinc-700 dark:text-zinc-300 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 disabled:opacity-40 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <Download size={13} />
                Export JSON
              </button>
              <button
                type="button"
                onClick={exportHistoryPdf}
                disabled={filteredRuns.length === 0}
                className="px-3 py-1.5 text-xs font-semibold text-white bg-purple-600 hover:bg-purple-500 disabled:opacity-40 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <FileText size={13} />
                Export PDF
              </button>
            </div>
          </div>

          <div className="flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-3">
            <div className="relative flex-1 max-w-sm">
              <Search size={14} className="absolute left-3 top-2.5 text-zinc-400" />
              <input
                type="text"
                value={historySearch}
                onChange={(e) => setHistorySearch(e.target.value)}
                placeholder="Search by schedule, target URL, or drift reason..."
                className="w-full pl-9 pr-3 py-2 text-xs bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-purple-500"
              />
            </div>

            <div className="flex items-center gap-2 flex-wrap">
              <select
                value={historyJobFilter}
                onChange={(e) => setHistoryJobFilter(e.target.value)}
                className="px-2.5 py-2 text-xs bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg text-zinc-800 dark:text-zinc-200"
              >
                <option value="ALL">All Schedules</option>
                {jobs.map((j) => (
                  <option key={j.id} value={j.id}>
                    {j.name}
                  </option>
                ))}
              </select>

              <select
                value={historyStatusFilter}
                onChange={(e) => setHistoryStatusFilter(e.target.value)}
                className="px-2.5 py-2 text-xs bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg text-zinc-800 dark:text-zinc-200"
              >
                <option value="ALL">All Statuses</option>
                <option value="success">Success</option>
                <option value="warning">Warning</option>
                <option value="regression">Regression</option>
                <option value="error">Error</option>
              </select>

              <select
                value={historyScopeFilter}
                onChange={(e) => setHistoryScopeFilter(e.target.value)}
                className="px-2.5 py-2 text-xs bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg text-zinc-800 dark:text-zinc-200"
              >
                <option value="ALL">All Scopes</option>
                <option value="both">WAF + OWASP</option>
                <option value="waf">WAF Probes</option>
                <option value="owasp">OWASP Audit</option>
              </select>

              <button
                type="button"
                onClick={() => setShowHistoryCharts((v) => !v)}
                className={`px-3 py-2 text-xs font-medium rounded-lg border transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 ${
                  showHistoryCharts
                    ? 'bg-purple-50 dark:bg-purple-950/30 border-purple-200 dark:border-purple-800/70 text-purple-700 dark:text-purple-300'
                    : 'bg-zinc-50 dark:bg-zinc-800 border-zinc-200 dark:border-zinc-700 text-zinc-700 dark:text-zinc-300'
                }`}
              >
                <TrendingDown size={13} />
                {showHistoryCharts ? 'Hide Drift Charts' : 'Show Drift Charts'}
              </button>
            </div>
          </div>

          {/* Embedded Baseline Drift & Regression Trend Charts */}
          {showHistoryCharts && (
            <div className="pt-4 pb-5 border-y border-zinc-200 dark:border-zinc-800 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h5 className="text-xs font-bold text-zinc-900 dark:text-zinc-100">
                    Baseline Drift & Regression Trends
                  </h5>
                  <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                    Synchronized with active history filters · Click any plotted point or bar to inspect that run
                  </p>
                </div>

                <div className="inline-flex items-center gap-1 p-0.5 bg-zinc-100 dark:bg-zinc-800 rounded-lg text-xs self-start">
                  {[15, 30, 100].map((win) => (
                    <button
                      key={win}
                      type="button"
                      onClick={() => setHistoryChartWindow(win)}
                      className={`px-2.5 py-1 rounded-md font-medium whitespace-nowrap ${
                        historyChartWindow === win
                          ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                          : 'text-zinc-500 dark:text-zinc-400'
                      }`}
                    >
                      {win === 100 ? 'All Runs' : `Last ${win}`}
                    </button>
                  ))}
                </div>
              </div>

              {/* Compact Tabular Drift Telemetry Row */}
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 py-3 px-4 rounded-xl bg-zinc-50 dark:bg-zinc-950/60 border border-zinc-200/80 dark:border-zinc-800/80">
                <div className="space-y-0.5">
                  <div className="text-[11px] text-zinc-500 dark:text-zinc-400">Regressions in Window</div>
                  <div
                    className={`text-sm font-bold font-mono tabular-nums ${
                      historyDriftStats.regressionCount > 0
                        ? 'text-red-600 dark:text-red-400'
                        : 'text-emerald-600 dark:text-emerald-400'
                    }`}
                  >
                    {historyDriftStats.regressionCount} / {historyDriftStats.total}
                    <span className="text-[11px] font-normal text-zinc-500 ml-1.5">
                      ({historyDriftStats.regressionRate}%)
                    </span>
                  </div>
                </div>

                <div className="space-y-0.5">
                  <div className="text-[11px] text-zinc-500 dark:text-zinc-400">Worst OWASP Drift</div>
                  <div
                    className={`text-sm font-bold font-mono tabular-nums ${
                      historyDriftStats.worstScoreDelta !== null && historyDriftStats.worstScoreDelta <= -5
                        ? 'text-red-600 dark:text-red-400'
                        : 'text-zinc-900 dark:text-zinc-100'
                    }`}
                  >
                    {historyDriftStats.worstScoreDelta !== null
                      ? `${historyDriftStats.worstScoreDelta > 0 ? '+' : ''}${historyDriftStats.worstScoreDelta} pts`
                      : '—'}
                  </div>
                </div>

                <div className="space-y-0.5">
                  <div className="text-[11px] text-zinc-500 dark:text-zinc-400">Worst WAF Block Drift</div>
                  <div
                    className={`text-sm font-bold font-mono tabular-nums ${
                      historyDriftStats.worstWafDelta !== null && historyDriftStats.worstWafDelta <= -10
                        ? 'text-red-600 dark:text-red-400'
                        : 'text-zinc-900 dark:text-zinc-100'
                    }`}
                  >
                    {historyDriftStats.worstWafDelta !== null
                      ? `${historyDriftStats.worstWafDelta > 0 ? '+' : ''}${historyDriftStats.worstWafDelta}%`
                      : '—'}
                  </div>
                </div>

                <div className="space-y-0.5">
                  <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                    {historyDriftStats.selectedBaseline ? 'Pinned Baseline' : 'Canary Executions'}
                  </div>
                  <div className="text-sm font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
                    {historyDriftStats.selectedBaseline ? (
                      <span>
                        OWASP {historyDriftStats.selectedBaseline.owaspComplianceScore ?? '—'} · WAF{' '}
                        {historyDriftStats.selectedBaseline.wafBlockRate !== null
                          ? `${historyDriftStats.selectedBaseline.wafBlockRate}%`
                          : '—'}
                      </span>
                    ) : (
                      <span
                        className={
                          historyDriftStats.totalExecutions > 0
                            ? 'text-red-600 dark:text-red-400'
                            : 'text-emerald-600 dark:text-emerald-400'
                        }
                      >
                        {historyDriftStats.totalExecutions} detected
                      </span>
                    )}
                  </div>
                </div>
              </div>

              {historyDriftSeries.length === 0 ? (
                <div className="py-8 text-center text-xs text-zinc-500 dark:text-zinc-400">
                  Run a scheduled scan (or widen your filters) to render baseline drift and regression trend charts.
                </div>
              ) : (
                <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
                  {/* Chart 1: Baseline Drift Delta Timeline */}
                  <div className="space-y-2">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-semibold text-zinc-800 dark:text-zinc-200">
                        Baseline Drift Delta (OWASP pts & WAF Block %)
                      </span>
                      <span className="text-[11px] font-mono text-zinc-500">0 = On Baseline · -5 alert line</span>
                    </div>
                    <div className="h-64 w-full">
                      <ResponsiveContainer width="100%" height="100%">
                        <ComposedChart
                          data={historyDriftSeries}
                          margin={{ top: 10, right: 16, left: -12, bottom: 0 }}
                          onClick={(state: any) => {
                            const runId = state?.activePayload?.[0]?.payload?.runId;
                            if (runId) void handleOpenRunDetail(runId);
                          }}
                        >
                          <CartesianGrid strokeDasharray="3 3" stroke="#52525b" opacity={0.18} />
                          <XAxis dataKey="label" tick={{ fontSize: 11, fill: '#71717a' }} />
                          <YAxis tick={{ fontSize: 11, fill: '#71717a' }} />
                          <ReferenceLine y={0} stroke="#71717a" strokeWidth={1.5} />
                          <ReferenceLine y={-5} stroke="#dc2626" strokeDasharray="4 4" opacity={0.7} />
                          <Tooltip
                            content={({ active, payload }) => {
                              if (!active || !payload || payload.length === 0) return null;
                              const p = payload[0].payload;
                              return (
                                <div className="bg-zinc-900 border border-zinc-700 rounded-lg p-3 text-xs text-zinc-100 shadow-lg space-y-1 max-w-xs">
                                  <div className="font-semibold text-white">{p.jobName}</div>
                                  <div className="font-mono text-[11px] text-zinc-400">{p.fullTimestamp}</div>
                                  <div className="pt-1 border-t border-zinc-800 font-mono tabular-nums space-y-0.5 text-[11px]">
                                    <div>
                                      OWASP Drift:{' '}
                                      <span
                                        className={
                                          p.scoreDelta !== null && p.scoreDelta < 0
                                            ? 'text-red-400 font-bold'
                                            : 'text-emerald-400 font-bold'
                                        }
                                      >
                                        {p.scoreDelta !== null
                                          ? `${p.scoreDelta > 0 ? '+' : ''}${p.scoreDelta} pts`
                                          : 'N/A'}
                                      </span>
                                      {p.owaspComplianceScore !== null ? ` (Score ${p.owaspComplianceScore})` : ''}
                                    </div>
                                    <div>
                                      WAF Block Drift:{' '}
                                      <span
                                        className={
                                          p.wafRateDelta !== null && p.wafRateDelta < 0
                                            ? 'text-red-400 font-bold'
                                            : 'text-emerald-400 font-bold'
                                        }
                                      >
                                        {p.wafRateDelta !== null
                                          ? `${p.wafRateDelta > 0 ? '+' : ''}${p.wafRateDelta}%`
                                          : 'N/A'}
                                      </span>
                                      {p.wafBlockRate !== null ? ` (${p.wafBlockRate}%)` : ''}
                                    </div>
                                  </div>
                                  <div className="text-[11px] text-zinc-300 pt-1">{p.topDriftReason}</div>
                                </div>
                              );
                            }}
                          />
                          <Legend wrapperStyle={{ fontSize: '11px' }} />
                          <Area
                            type="monotone"
                            dataKey="scoreDelta"
                            name="OWASP Score Drift (pts)"
                            stroke="#7c3aed"
                            fill="#7c3aed"
                            fillOpacity={0.14}
                            strokeWidth={2}
                            connectNulls
                            dot={(props: any) => {
                              const { cx, cy, payload } = props;
                              if (cx === undefined || cy === undefined || payload?.scoreDelta === null) return <g />;
                              const isReg = payload.regressionDetected;
                              return (
                                <circle
                                  key={`owasp-dot-${payload.runId}`}
                                  cx={cx}
                                  cy={cy}
                                  r={isReg ? 4.5 : 3}
                                  fill={isReg ? '#dc2626' : '#7c3aed'}
                                  stroke="#ffffff"
                                  strokeWidth={1}
                                  style={{ cursor: 'pointer' }}
                                />
                              );
                            }}
                          />
                          <Line
                            type="monotone"
                            dataKey="wafRateDelta"
                            name="WAF Block Drift (%)"
                            stroke="#16a34a"
                            strokeWidth={2}
                            connectNulls
                            dot={{ r: 3 }}
                          />
                        </ComposedChart>
                      </ResponsiveContainer>
                    </div>
                  </div>

                  {/* Chart 2: Regression Signals & Cumulative Trend */}
                  <div className="space-y-2">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-semibold text-zinc-800 dark:text-zinc-200">
                        Regression Findings & Cumulative Drift Trend
                      </span>
                      <span className="text-[11px] font-mono text-zinc-500">Bars: per-run signals · Line: cumulative</span>
                    </div>
                    <div className="h-64 w-full">
                      <ResponsiveContainer width="100%" height="100%">
                        <ComposedChart
                          data={historyDriftSeries}
                          margin={{ top: 10, right: 16, left: -12, bottom: 0 }}
                          onClick={(state: any) => {
                            const runId = state?.activePayload?.[0]?.payload?.runId;
                            if (runId) void handleOpenRunDetail(runId);
                          }}
                        >
                          <CartesianGrid strokeDasharray="3 3" stroke="#52525b" opacity={0.18} />
                          <XAxis dataKey="label" tick={{ fontSize: 11, fill: '#71717a' }} />
                          <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#71717a' }} />
                          <Tooltip
                            content={({ active, payload }) => {
                              if (!active || !payload || payload.length === 0) return null;
                              const p = payload[0].payload;
                              return (
                                <div className="bg-zinc-900 border border-zinc-700 rounded-lg p-3 text-xs text-zinc-100 shadow-lg space-y-1 max-w-xs">
                                  <div className="font-semibold text-white">{p.jobName}</div>
                                  <div className="font-mono text-[11px] text-zinc-400">
                                    {p.fullTimestamp} · {p.status.toUpperCase()}
                                  </div>
                                  <div className="pt-1 border-t border-zinc-800 font-mono tabular-nums space-y-0.5 text-[11px]">
                                    <div>Drift Signals This Run: {p.driftSignals}</div>
                                    <div>Canary Executions: {p.executionsDetected}</div>
                                    <div>Cumulative Regressions: {p.cumulativeRegressions}</div>
                                  </div>
                                  <div className="text-[11px] text-zinc-300 pt-1">{p.topDriftReason}</div>
                                </div>
                              );
                            }}
                          />
                          <Legend wrapperStyle={{ fontSize: '11px' }} />
                          <Bar
                            dataKey="driftSignals"
                            name="Drift Signals (Run)"
                            radius={[4, 4, 0, 0]}
                            maxBarSize={28}
                            style={{ cursor: 'pointer' }}
                          >
                            {historyDriftSeries.map((entry) => (
                              <Cell
                                key={`cell-${entry.runId}`}
                                fill={
                                  entry.regressionDetected
                                    ? '#dc2626'
                                    : entry.status === 'warning'
                                    ? '#d97706'
                                    : '#16a34a'
                                }
                              />
                            ))}
                          </Bar>
                          <Line
                            type="monotone"
                            dataKey="cumulativeRegressions"
                            name="Cumulative Regressions"
                            stroke="#d97706"
                            strokeWidth={2}
                            dot={{ r: 3 }}
                          />
                        </ComposedChart>
                      </ResponsiveContainer>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {filteredRuns.length === 0 ? (
            <div className="py-10 text-center text-xs text-zinc-500 dark:text-zinc-400">
              No execution history matches your current filters.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400">
                    <th className="pb-2.5 pr-3 font-semibold">Timestamp</th>
                    <th className="pb-2.5 pr-3 font-semibold">Schedule & Target</th>
                    <th className="pb-2.5 pr-3 font-semibold">Outcome</th>
                    <th className="pb-2.5 pr-3 font-semibold text-right">OWASP</th>
                    <th className="pb-2.5 pr-3 font-semibold text-right">WAF Block</th>
                    <th className="pb-2.5 pr-3 font-semibold text-right">Latency</th>
                    <th className="pb-2.5 font-semibold text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                  {filteredRuns.map((run) => {
                    const statusClass =
                      run.status === 'regression' || run.status === 'error'
                        ? 'text-red-600 dark:text-red-400'
                        : run.status === 'warning'
                        ? 'text-amber-600 dark:text-amber-400'
                        : 'text-emerald-600 dark:text-emerald-400';
                    return (
                      <tr key={run.id} className="hover:bg-zinc-50 dark:hover:bg-zinc-800/40">
                        <td className="py-3 pr-3 font-mono text-[11px] tabular-nums text-zinc-500 whitespace-nowrap">
                          <div>{new Date(run.finishedAt).toLocaleString()}</div>
                          <div className="text-zinc-400">
                            {run.triggerType} · {run.durationMs}ms
                          </div>
                        </td>
                        <td className="py-3 pr-3">
                          <div className="font-semibold text-zinc-900 dark:text-zinc-100">{run.jobName}</div>
                          <div className="font-mono text-[11px] text-zinc-500 truncate max-w-xs">
                            {run.targetUrl} · {formatScopeLabel(run.scanScope)}
                          </div>
                        </td>
                        <td className="py-3 pr-3 whitespace-nowrap">
                          <div className={`font-semibold capitalize ${statusClass}`}>{run.status}</div>
                          {run.webhookStatus && (
                            <div className="text-[11px] text-zinc-400 truncate max-w-[180px]">
                              Webhook: {run.webhookStatus}
                            </div>
                          )}
                        </td>
                        <td className="py-3 pr-3 text-right font-mono tabular-nums whitespace-nowrap">
                          <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                            {run.owaspComplianceScore !== null ? `${run.owaspComplianceScore}/100` : '—'}
                          </div>
                          <div className="text-[11px] text-zinc-500">
                            {run.headerGrade ? `Grade ${run.headerGrade}` : ''}
                            {run.scoreDelta !== null && run.scoreDelta !== 0
                              ? ` (${run.scoreDelta > 0 ? '+' : ''}${run.scoreDelta})`
                              : ''}
                          </div>
                        </td>
                        <td className="py-3 pr-3 text-right font-mono tabular-nums whitespace-nowrap">
                          <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                            {run.wafBlockRate !== null ? `${run.wafBlockRate}%` : '—'}
                          </div>
                          <div className="text-[11px] text-zinc-500">
                            {run.wafProbesTotal > 0 ? `${run.wafProbesBlocked}/${run.wafProbesTotal}` : 'n/a'}
                          </div>
                        </td>
                        <td className="py-3 pr-3 text-right font-mono tabular-nums text-zinc-600 dark:text-zinc-400 whitespace-nowrap">
                          {run.avgLatencyMs}ms
                        </td>
                        <td className="py-3 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => void handleOpenRunDetail(run.id)}
                              className="px-2.5 py-1 text-xs font-medium text-zinc-700 dark:text-zinc-300 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 rounded-md inline-flex items-center gap-1"
                            >
                              <Eye size={12} />
                              Inspect
                            </button>
                            <button
                              type="button"
                              onClick={() => void handleSyncRunById(run.id)}
                              title="Sync findings to OWASP Matrix"
                              className="p-1.5 text-zinc-500 hover:text-purple-600 dark:hover:text-purple-400 rounded-md hover:bg-zinc-100 dark:hover:bg-zinc-800"
                            >
                              <ClipboardCheck size={13} />
                            </button>
                            <button
                              type="button"
                              onClick={() => void handleDeleteRun(run.id)}
                              title="Delete run record"
                              className="p-1.5 text-zinc-400 hover:text-red-600 dark:hover:text-red-400 rounded-md hover:bg-zinc-100 dark:hover:bg-zinc-800"
                            >
                              <Trash2 size={13} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* SCHEDULE COMPOSER MODAL */}
      {composerOpen && (
        <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl max-w-2xl w-full max-h-[90vh] overflow-y-auto shadow-xl">
            <div className="flex items-center justify-between px-6 py-4 border-b border-zinc-200 dark:border-zinc-800 sticky top-0 bg-white dark:bg-zinc-900 z-10">
              <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">
                {editingJobId ? 'Edit Automated Scan Schedule' : 'Create Automated Scan Schedule'}
              </h3>
              <button
                type="button"
                onClick={() => setComposerOpen(false)}
                className="p-1 text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 rounded-md"
              >
                <X size={16} />
              </button>
            </div>

            <form onSubmit={handleSaveSchedule} className="p-6 space-y-5 text-xs">
              {formError && (
                <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 text-red-700 dark:text-red-300">
                  {formError}
                </div>
              )}

              {/* Name & Target */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label className="font-semibold text-zinc-700 dark:text-zinc-300">Schedule Name</label>
                  <input
                    type="text"
                    value={formName}
                    onChange={(e) => setFormName(e.target.value)}
                    placeholder="Production Gateway WAF & OWASP"
                    className="w-full px-3 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-purple-500"
                  />
                </div>
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <label className="font-semibold text-zinc-700 dark:text-zinc-300">Target URL</label>
                    <button
                      type="button"
                      onClick={() => setFormTargetUrl('http://localhost:3000/api/mock/waf-lab')}
                      className="text-[11px] text-purple-600 dark:text-purple-400 hover:underline"
                    >
                      Use Lab Target
                    </button>
                  </div>
                  <input
                    type="url"
                    required
                    value={formTargetUrl}
                    onChange={(e) => setFormTargetUrl(e.target.value)}
                    placeholder="https://your-authorized-target.example"
                    className="w-full px-3 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-purple-500"
                  />
                </div>
              </div>

              {/* Scan Scope */}
              <div className="space-y-1.5">
                <label className="font-semibold text-zinc-700 dark:text-zinc-300">Scan Scope</label>
                <div className="grid grid-cols-3 gap-2">
                  {(
                    [
                      { id: 'both', label: 'WAF + OWASP Suite', desc: 'Full checks + CRS probes' },
                      { id: 'waf', label: 'WAF Probes Only', desc: 'CRS v4.x sensitivity' },
                      { id: 'owasp', label: 'OWASP Audit Only', desc: 'Headers, CORS, TRACE, SRI' },
                    ] as const
                  ).map((opt) => (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setFormScope(opt.id)}
                      className={`p-2.5 rounded-lg border text-left transition-colors ${
                        formScope === opt.id
                          ? 'border-purple-500 bg-purple-50/70 dark:bg-purple-950/30 text-zinc-900 dark:text-zinc-100'
                          : 'border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-400 hover:bg-zinc-50 dark:hover:bg-zinc-800/60'
                      }`}
                    >
                      <div className="font-semibold">{opt.label}</div>
                      <div className="text-[11px] text-zinc-500">{opt.desc}</div>
                    </button>
                  ))}
                </div>
              </div>

              {/* Cadence Mode: Preset vs Cron */}
              <div className="space-y-3 pt-2 border-t border-zinc-200 dark:border-zinc-800">
                <div className="flex items-center justify-between">
                  <label className="font-semibold text-zinc-700 dark:text-zinc-300">Schedule Cadence</label>
                  <div className="inline-flex items-center gap-1 p-0.5 bg-zinc-100 dark:bg-zinc-800 rounded-lg">
                    <button
                      type="button"
                      onClick={() => setFormScheduleMode('preset')}
                      className={`px-2.5 py-1 rounded-md font-medium ${
                        formScheduleMode === 'preset'
                          ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                          : 'text-zinc-500'
                      }`}
                    >
                      Preset Interval
                    </button>
                    <button
                      type="button"
                      onClick={() => setFormScheduleMode('cron')}
                      className={`px-2.5 py-1 rounded-md font-medium ${
                        formScheduleMode === 'cron'
                          ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                          : 'text-zinc-500'
                      }`}
                    >
                      Custom Cron (UTC)
                    </button>
                  </div>
                </div>

                {formScheduleMode === 'preset' ? (
                  <div className="flex flex-wrap gap-2">
                    {INTERVAL_PRESETS.map((preset) => (
                      <button
                        key={preset.minutes}
                        type="button"
                        onClick={() => setFormIntervalMinutes(preset.minutes)}
                        className={`px-3 py-1.5 rounded-lg border font-medium transition-colors whitespace-nowrap ${
                          formIntervalMinutes === preset.minutes
                            ? 'border-purple-500 bg-purple-600 text-white'
                            : 'border-zinc-200 dark:border-zinc-700 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-50 dark:hover:bg-zinc-800'
                        }`}
                      >
                        {preset.label}
                      </button>
                    ))}
                  </div>
                ) : (
                  <div className="space-y-2">
                    <div className="flex items-center gap-2">
                      <input
                        type="text"
                        value={formCronExpr}
                        onChange={(e) => setFormCronExpr(e.target.value)}
                        placeholder="0 */4 * * *"
                        className="flex-1 px-3 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-purple-500"
                      />
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {CRON_EXAMPLES.map((ex) => (
                        <button
                          key={ex.expr}
                          type="button"
                          onClick={() => setFormCronExpr(ex.expr)}
                          className="px-2 py-1 text-[11px] bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-600 dark:text-zinc-300 rounded-md font-mono"
                        >
                          {ex.label} ({ex.expr})
                        </button>
                      ))}
                    </div>
                    {cronPreview && (
                      <div
                        className={`p-2.5 rounded-lg text-[11px] ${
                          cronPreview.valid
                            ? 'bg-emerald-50/70 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300'
                            : 'bg-red-50 dark:bg-red-950/30 text-red-700 dark:text-red-300'
                        }`}
                      >
                        {cronPreview.valid ? (
                          <div className="space-y-1">
                            <div className="font-semibold">{cronPreview.description}</div>
                            {cronPreview.nextRuns && cronPreview.nextRuns.length > 0 && (
                              <div className="font-mono tabular-nums text-zinc-600 dark:text-zinc-400">
                                Next runs (UTC):{' '}
                                {cronPreview.nextRuns
                                  .map((iso) => new Date(iso).toUTCString().replace(' GMT', ''))
                                  .join(' · ')}
                              </div>
                            )}
                          </div>
                        ) : (
                          <span>{cronPreview.error}</span>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* WAF Sensitivity Options */}
              {formScope !== 'owasp' && (
                <div className="space-y-3 pt-2 border-t border-zinc-200 dark:border-zinc-800">
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                    <div className="space-y-1">
                      <label className="font-semibold text-zinc-700 dark:text-zinc-300">Paranoia Level</label>
                      <select
                        value={formParanoiaLevel}
                        onChange={(e) => setFormParanoiaLevel(Number(e.target.value) as 1 | 2 | 3 | 4)}
                        className="w-full px-2.5 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg text-zinc-900 dark:text-zinc-100"
                      >
                        <option value={1}>PL1 (Baseline)</option>
                        <option value={2}>PL2 (Recommended)</option>
                        <option value={3}>PL3 (Strict)</option>
                        <option value={4}>PL4 (Maximum)</option>
                      </select>
                    </div>
                    <div className="space-y-1">
                      <label className="font-semibold text-zinc-700 dark:text-zinc-300">HTTP Method</label>
                      <select
                        value={formMethod}
                        onChange={(e) => setFormMethod(e.target.value as SupportedHttpMethod)}
                        className="w-full px-2.5 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg text-zinc-900 dark:text-zinc-100 font-mono"
                      >
                        {HTTP_METHODS.map((m) => (
                          <option key={m} value={m}>
                            {m}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div className="space-y-1">
                      <label className="font-semibold text-zinc-700 dark:text-zinc-300">Placement</label>
                      <select
                        value={formContentType}
                        onChange={(e) => setFormContentType(e.target.value as RequestPlacement)}
                        className="w-full px-2.5 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg text-zinc-900 dark:text-zinc-100"
                      >
                        <option value="query">Query String</option>
                        <option value="json">JSON Body</option>
                        <option value="form">Form Body</option>
                        <option value="header">Custom Header</option>
                      </select>
                    </div>
                    <div className="space-y-1">
                      <label className="font-semibold text-zinc-700 dark:text-zinc-300">Depth</label>
                      <select
                        value={formSensitivity}
                        onChange={(e) => setFormSensitivity(e.target.value as ScanSensitivity)}
                        className="w-full px-2.5 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg text-zinc-900 dark:text-zinc-100"
                      >
                        <option value="fast">Fast</option>
                        <option value="balanced">Balanced</option>
                        <option value="comprehensive">Comprehensive</option>
                      </select>
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <label className="font-semibold text-zinc-700 dark:text-zinc-300">
                      Diagnostic WAF Probes ({formProbeIds.length} selected)
                    </label>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      {availableProbes.map((probe) => {
                        const checked = formProbeIds.includes(probe.id);
                        return (
                          <label
                            key={probe.id}
                            className={`flex items-start gap-2 p-2 rounded-lg border cursor-pointer transition-colors ${
                              checked
                                ? 'border-purple-500/60 bg-purple-50/40 dark:bg-purple-950/20'
                                : 'border-zinc-200 dark:border-zinc-800'
                            }`}
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => handleToggleProbe(probe.id)}
                              className="mt-0.5 accent-purple-600"
                            />
                            <div className="min-w-0">
                              <div className="font-medium text-zinc-800 dark:text-zinc-200">{probe.name}</div>
                              <div className="text-[11px] font-mono text-zinc-500">
                                {probe.crsRuleId} · {probe.owaspCode}
                              </div>
                            </div>
                          </label>
                        );
                      })}
                    </div>
                  </div>
                </div>
              )}

              {/* Post-Scan Actions, Alerts & Webhooks */}
              <div className="space-y-3 pt-2 border-t border-zinc-200 dark:border-zinc-800">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <label className="flex items-center gap-2 text-zinc-700 dark:text-zinc-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={formAutoSync}
                      onChange={(e) => setFormAutoSync(e.target.checked)}
                      className="accent-purple-600"
                    />
                    Auto-sync findings into OWASP Matrix checklist
                  </label>
                  <label className="flex items-center gap-2 text-zinc-700 dark:text-zinc-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={formAlertOnRegression}
                      onChange={(e) => setFormAlertOnRegression(e.target.checked)}
                      className="accent-purple-600"
                    />
                    Raise regression alerts on baseline drift
                  </label>
                </div>

                <div className="flex items-center justify-between gap-3">
                  <label className="font-medium text-zinc-700 dark:text-zinc-300">
                    Alert when OWASP compliance score falls below:
                  </label>
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={0}
                      max={100}
                      value={formAlertMinScore}
                      onChange={(e) => setFormAlertMinScore(Math.min(100, Math.max(0, Number(e.target.value) || 0)))}
                      className="w-20 px-2.5 py-1.5 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg font-mono tabular-nums text-right text-zinc-900 dark:text-zinc-100"
                    />
                    <span className="text-zinc-500 font-mono">/ 100</span>
                  </div>
                </div>

                {/* Webhook configuration */}
                <div className="space-y-2.5 pt-2 border-t border-zinc-200 dark:border-zinc-800">
                  <label className="flex items-center gap-2 font-semibold text-zinc-800 dark:text-zinc-200 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={formWebhookEnabled}
                      onChange={(e) => setFormWebhookEnabled(e.target.checked)}
                      className="accent-purple-600"
                    />
                    <Webhook size={13} className="text-purple-500" />
                    Send webhook notification on regressions, score drops, or failures
                  </label>

                  {formWebhookEnabled && (
                    <div className="space-y-2 pl-5">
                      <div className="flex flex-col sm:flex-row gap-2">
                        <input
                          type="url"
                          required={formWebhookEnabled}
                          value={formWebhookUrl}
                          onChange={(e) => setFormWebhookUrl(e.target.value)}
                          placeholder="https://hooks.slack.com/services/... or public webhook endpoint"
                          className="flex-1 px-3 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-purple-500"
                        />
                        <select
                          value={formWebhookFormat}
                          onChange={(e) => setFormWebhookFormat(e.target.value as WebhookFormat)}
                          className="px-2.5 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg text-zinc-900 dark:text-zinc-100"
                        >
                          <option value="json">Generic JSON</option>
                          <option value="slack">Slack</option>
                          <option value="discord">Discord</option>
                        </select>
                        <button
                          type="button"
                          onClick={() => void handleTestWebhook()}
                          disabled={testingWebhook || !formWebhookUrl.trim()}
                          className="px-3 py-2 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 disabled:opacity-40 text-zinc-800 dark:text-zinc-200 rounded-lg font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
                        >
                          {testingWebhook ? <RefreshCw size={12} className="animate-spin" /> : <Send size={12} />}
                          Test Webhook
                        </button>
                      </div>
                      {webhookTestResult && (
                        <div
                          className={`text-[11px] ${
                            webhookTestResult.ok
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : 'text-red-600 dark:text-red-400'
                          }`}
                        >
                          {webhookTestResult.message}
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {!editingJobId && (
                  <label className="flex items-center gap-2 text-zinc-700 dark:text-zinc-300 pt-1 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={formRunImmediately}
                      onChange={(e) => setFormRunImmediately(e.target.checked)}
                      className="accent-purple-600"
                    />
                    Run initial scan immediately to capture baseline snapshot
                  </label>
                )}
              </div>

              <div className="flex items-center justify-end gap-2 pt-4 border-t border-zinc-200 dark:border-zinc-800">
                <button
                  type="button"
                  onClick={() => setComposerOpen(false)}
                  className="px-4 py-2 text-xs font-medium text-zinc-700 dark:text-zinc-300 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 rounded-lg"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingJob}
                  className="px-4 py-2 text-xs font-semibold text-white bg-purple-600 hover:bg-purple-500 disabled:opacity-50 rounded-lg inline-flex items-center gap-1.5"
                >
                  {savingJob && <RefreshCw size={12} className="animate-spin" />}
                  {editingJobId ? 'Save Changes' : 'Save Schedule'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* RUN DETAIL INSPECTION MODAL */}
      {(selectedRunDetail || loadingRunDetail) && (
        <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl max-w-3xl w-full max-h-[88vh] overflow-y-auto shadow-xl">
            <div className="flex items-center justify-between px-6 py-4 border-b border-zinc-200 dark:border-zinc-800 sticky top-0 bg-white dark:bg-zinc-900 z-10">
              <div>
                <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">
                  {selectedRunDetail ? selectedRunDetail.jobName : 'Loading Run Details...'}
                </h3>
                {selectedRunDetail && (
                  <p className="text-[11px] font-mono text-zinc-500">
                    {selectedRunDetail.targetUrl} · {new Date(selectedRunDetail.finishedAt).toLocaleString()}
                  </p>
                )}
              </div>
              <button
                type="button"
                onClick={() => setSelectedRunDetail(null)}
                className="p-1 text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 rounded-md"
              >
                <X size={16} />
              </button>
            </div>

            {loadingRunDetail || !selectedRunDetail ? (
              <div className="p-10 text-center text-xs text-zinc-500">Loading execution details...</div>
            ) : (
              <div className="p-6 space-y-5 text-xs">
                {/* Summary Strip */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pb-4 border-b border-zinc-200 dark:border-zinc-800 font-mono tabular-nums">
                  <div>
                    <div className="text-[11px] font-sans text-zinc-500">OWASP Score</div>
                    <div className="text-lg font-bold text-zinc-900 dark:text-zinc-100">
                      {selectedRunDetail.owaspComplianceScore !== null
                        ? `${selectedRunDetail.owaspComplianceScore}/100`
                        : '—'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] font-sans text-zinc-500">Header Grade</div>
                    <div className="text-lg font-bold text-zinc-900 dark:text-zinc-100">
                      {selectedRunDetail.headerGrade || '—'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] font-sans text-zinc-500">WAF Block Rate</div>
                    <div className="text-lg font-bold text-zinc-900 dark:text-zinc-100">
                      {selectedRunDetail.wafBlockRate !== null ? `${selectedRunDetail.wafBlockRate}%` : '—'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] font-sans text-zinc-500">Executions</div>
                    <div
                      className={`text-lg font-bold ${
                        selectedRunDetail.executionsDetected > 0
                          ? 'text-red-600 dark:text-red-400'
                          : 'text-emerald-600 dark:text-emerald-400'
                      }`}
                    >
                      {selectedRunDetail.executionsDetected}
                    </div>
                  </div>
                </div>

                {/* Action bar */}
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => syncRunDetailToMatrix(selectedRunDetail, false)}
                    className="px-3 py-1.5 bg-purple-600 hover:bg-purple-500 text-white rounded-lg font-semibold inline-flex items-center gap-1.5"
                  >
                    <ClipboardCheck size={13} />
                    Sync to OWASP Matrix
                  </button>
                  <button
                    type="button"
                    onClick={() => void handlePromoteBaseline(selectedRunDetail.jobId, selectedRunDetail.id)}
                    className="px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 rounded-lg font-medium inline-flex items-center gap-1.5"
                  >
                    <BookmarkCheck size={13} />
                    Set as Baseline
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard.writeText(JSON.stringify(selectedRunDetail, null, 2));
                      setCopiedJson(true);
                      setTimeout(() => setCopiedJson(false), 1800);
                    }}
                    className="px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 rounded-lg font-medium inline-flex items-center gap-1.5"
                  >
                    {copiedJson ? <Check size={13} className="text-emerald-500" /> : <Copy size={13} />}
                    {copiedJson ? 'Copied JSON' : 'Copy JSON'}
                  </button>
                </div>

                {/* Drift reasons */}
                {selectedRunDetail.driftReasons.length > 0 && (
                  <div className="p-3.5 rounded-xl bg-red-50 dark:bg-red-950/30 border border-red-200 dark:border-red-900/60 space-y-1">
                    <div className="font-semibold text-red-700 dark:text-red-300">Baseline Drift Findings</div>
                    <ul className="list-disc pl-4 space-y-0.5 text-red-700 dark:text-red-300">
                      {selectedRunDetail.driftReasons.map((reason, idx) => (
                        <li key={idx}>{reason}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* WAF Probes Table */}
                {selectedRunDetail.wafProbes.length > 0 && (
                  <div className="space-y-2">
                    <h4 className="font-bold text-zinc-900 dark:text-zinc-100">
                      WAF Sensitivity Probes ({selectedRunDetail.wafProbes.length})
                    </h4>
                    <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-xl">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 bg-zinc-50 dark:bg-zinc-800/40">
                            <th className="py-2 px-3 font-semibold">Probe</th>
                            <th className="py-2 px-3 font-semibold">Verdict</th>
                            <th className="py-2 px-3 font-semibold text-right">HTTP</th>
                            <th className="py-2 px-3 font-semibold text-right">CRS Score</th>
                            <th className="py-2 px-3 font-semibold text-right">Latency</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
                          {selectedRunDetail.wafProbes.map((p) => (
                            <tr key={p.probeId}>
                              <td className="py-2 px-3">
                                <div className="font-medium text-zinc-900 dark:text-zinc-100">{p.probeName}</div>
                                <div className="font-mono text-[11px] text-zinc-500">
                                  {p.crsRuleId} · {p.owaspCode}
                                </div>
                              </td>
                              <td className="py-2 px-3 font-semibold">
                                <span
                                  className={
                                    p.executionDetected
                                      ? 'text-red-600 dark:text-red-400'
                                      : p.wafBlocked
                                      ? 'text-emerald-600 dark:text-emerald-400'
                                      : 'text-amber-600 dark:text-amber-400'
                                  }
                                >
                                  {p.verdict}
                                </span>
                              </td>
                              <td className="py-2 px-3 text-right font-mono tabular-nums">{p.httpStatus || 'ERR'}</td>
                              <td className="py-2 px-3 text-right font-mono tabular-nums">{p.crsInboundScore}</td>
                              <td className="py-2 px-3 text-right font-mono tabular-nums">{p.durationMs}ms</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {/* OWASP Audit Checks */}
                {selectedRunDetail.owaspChecks.length > 0 && (
                  <div className="space-y-2">
                    <h4 className="font-bold text-zinc-900 dark:text-zinc-100">
                      OWASP Top 10 Checks ({selectedRunDetail.owaspChecks.length})
                    </h4>
                    <div className="divide-y divide-zinc-100 dark:divide-zinc-800 border border-zinc-200 dark:border-zinc-800 rounded-xl">
                      {selectedRunDetail.owaspChecks.map((check) => (
                        <div key={check.id} className="p-3 flex items-start justify-between gap-3">
                          <div className="min-w-0">
                            <div className="font-medium text-zinc-900 dark:text-zinc-100">
                              <span className="font-mono text-zinc-500 mr-1.5">{check.categoryCode}</span>
                              {check.testName}
                            </div>
                            <div className="text-[11px] text-zinc-500 mt-0.5 whitespace-pre-wrap font-mono">
                              {check.evidence}
                            </div>
                          </div>
                          <span
                            className={`text-xs font-bold shrink-0 ${
                              check.status === 'PASS'
                                ? 'text-emerald-600 dark:text-emerald-400'
                                : check.status === 'FAIL'
                                ? 'text-red-600 dark:text-red-400'
                                : check.status === 'WARNING'
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-zinc-400'
                            }`}
                          >
                            {check.status}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
