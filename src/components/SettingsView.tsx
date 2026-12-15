import React, { useState, useEffect, useRef } from 'react';
import {
  Save,
  Key,
  ShieldAlert,
  ArrowUp,
  ArrowDown,
  LayoutDashboard,
  Menu,
  Mail,
  Download,
  Upload,
  HardDrive,
  CheckCircle2,
  AlertCircle,
  FileJson,
  SlidersHorizontal,
  RotateCcw,
  BellRing,
  Activity,
  FileText,
  Eye,
} from 'lucide-react';
import { isValidApiKey, isValidUrl } from '../utils/validation';
import {
  buildConfigBackup,
  downloadConfigBackup,
  parseAndValidateConfigBackup,
  type NetSecConfigBackup,
} from '../utils/configBackup';
import {
  ALERT_THRESHOLD_PRESETS,
  type GlobalAlertThresholds,
} from '../utils/secmonScope';
import { useSecurityMonitor } from '../context/SecurityMonitorContext';
import { useToast } from './Toast';
import UbuntuGuideGoogleDrivePanel from './UbuntuGuideGoogleDrivePanel';

interface SettingsViewProps {
  tabs?: { id: string; name: string; icon: any }[];
  coreTools?: { id: string; name: string; icon: any }[];
  tabOrder?: string[];
  coreToolsOrder?: string[];
  setTabOrder?: (order: string[]) => void;
  setCoreToolsOrder?: (order: string[]) => void;
  isDark?: boolean;
  enabledTabIds?: string[];
  enabledWidgetIds?: string[];
  widgetOrder?: string[];
  allWidgets?: { id: string; name: string }[];
  onRestoreConfig?: (config: NetSecConfigBackup) => void;
}

export default function SettingsView({ 
  tabs = [], 
  coreTools = [], 
  tabOrder = [], 
  coreToolsOrder = [], 
  setTabOrder, 
  setCoreToolsOrder,
  isDark = true,
  enabledTabIds = [],
  enabledWidgetIds = [],
  widgetOrder = [],
  allWidgets = [],
  onRestoreConfig,
}: SettingsViewProps) {
  const { showToast } = useToast();
  const { alertThresholds, updateAlertThresholds, resetAlertThresholds } = useSecurityMonitor();
  const restoreInputRef = useRef<HTMLInputElement | null>(null);
  const [backupStatus, setBackupStatus] = useState<{
    type: 'success' | 'error';
    message: string;
    details?: string[];
  } | null>(null);

  // Global Alert Thresholds local draft state
  const [thresholdDraft, setThresholdDraft] = useState<GlobalAlertThresholds>(alertThresholds);
  const [thresholdErrors, setThresholdErrors] = useState<Record<string, string>>({});
  const [thresholdsSavedBanner, setThresholdsSavedBanner] = useState(false);

  // On-Premise Ubuntu Installation Guide PDF state
  const [showUbuntuPdfPreview, setShowUbuntuPdfPreview] = useState(false);
  const [downloadingUbuntuPdf, setDownloadingUbuntuPdf] = useState(false);

  const handleDownloadUbuntuGuidePdf = async () => {
    if (downloadingUbuntuPdf) return;
    setDownloadingUbuntuPdf(true);
    try {
      const resp = await fetch('/api/docs/ubuntu-installation-guide.pdf');
      if (!resp.ok) throw new Error('Failed to download installation guide PDF.');
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'NetSec-Tool-Ubuntu-Installation-Guide.pdf';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      showToast('Downloaded NetSec-Tool-Ubuntu-Installation-Guide.pdf', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Unable to download installation guide PDF.', 'error');
    } finally {
      setDownloadingUbuntuPdf(false);
    }
  };

  useEffect(() => {
    setThresholdDraft(alertThresholds);
  }, [alertThresholds]);

  const [vtKey, setVtKey] = useState('');
  const [shodanKey, setShodanKey] = useState('');
  const [wpScanKey, setWpScanKey] = useState('');
  
  // Packet Sender Settings
  const [packetSenderUrl, setPacketSenderUrl] = useState('');
  const [packetSenderUsername, setPacketSenderUsername] = useState('');
  const [packetSenderPassword, setPacketSenderPassword] = useState('');
  const [packetSenderContent, setPacketSenderContent] = useState('');
  const [packetSenderInterval, setPacketSenderInterval] = useState('1000');
  const [packetSenderCount, setPacketSenderCount] = useState('3');

  const [saved, setSaved] = useState(false);
  const [localTabOrder, setLocalTabOrder] = useState<string[]>(tabOrder);
  const [localCoreToolsOrder, setLocalCoreToolsOrder] = useState<string[]>(coreToolsOrder);

  useEffect(() => {
    setLocalTabOrder(tabOrder);
  }, [tabOrder]);

  useEffect(() => {
    setLocalCoreToolsOrder(coreToolsOrder);
  }, [coreToolsOrder]);

  useEffect(() => {
    setVtKey(localStorage.getItem('vtApiKey') || '');
    setShodanKey(localStorage.getItem('shodanApiKey') || '');
    setWpScanKey(localStorage.getItem('wpScanApiKey') || '');
    
    setPacketSenderUrl(localStorage.getItem('packetSenderUrl') || '');
    setPacketSenderUsername(localStorage.getItem('packetSenderUsername') || '');
    setPacketSenderPassword(localStorage.getItem('packetSenderPassword') || '');
    setPacketSenderContent(localStorage.getItem('packetSenderContent') || 'HELO example.com\n');
    setPacketSenderInterval(localStorage.getItem('packetSenderInterval') || '1000');
    setPacketSenderCount(localStorage.getItem('packetSenderCount') || '3');
  }, []);

  const [errors, setErrors] = useState<Record<string, string>>({});

  const handleSave = () => {
    const newErrors: Record<string, string> = {};
    
    if (vtKey && !isValidApiKey(vtKey)) newErrors.vtKey = 'Invalid VirusTotal API key format.';
    if (shodanKey && !isValidApiKey(shodanKey)) newErrors.shodanKey = 'Invalid Shodan API key format.';
    if (wpScanKey && !isValidApiKey(wpScanKey)) newErrors.wpScanKey = 'Invalid WPScan API key format.';
    if (packetSenderUrl && !isValidUrl(packetSenderUrl)) newErrors.packetSenderUrl = 'Invalid target URL format.';
    
    if (Object.keys(newErrors).length > 0) {
      setErrors(newErrors);
      return;
    }
    
    setErrors({});
    localStorage.setItem('vtApiKey', vtKey);
    localStorage.setItem('shodanApiKey', shodanKey);
    localStorage.setItem('wpScanApiKey', wpScanKey);
    
    localStorage.setItem('packetSenderUrl', packetSenderUrl);
    localStorage.setItem('packetSenderUsername', packetSenderUsername);
    localStorage.setItem('packetSenderPassword', packetSenderPassword);
    localStorage.setItem('packetSenderContent', packetSenderContent);
    localStorage.setItem('packetSenderInterval', packetSenderInterval);
    localStorage.setItem('packetSenderCount', packetSenderCount);
    
    localStorage.setItem('tabOrder', JSON.stringify(localTabOrder));
    localStorage.setItem('coreToolsOrder', JSON.stringify(localCoreToolsOrder));
    
    if (setTabOrder) setTabOrder(localTabOrder);
    if (setCoreToolsOrder) setCoreToolsOrder(localCoreToolsOrder);

    setSaved(true);
    setTimeout(() => setSaved(false), 3000);
  };

  const moveItem = (array: string[], setArray: (arr: string[]) => void, index: number, direction: 'up' | 'down') => {
    const newArray = [...array];
    if (direction === 'up' && index > 0) {
      [newArray[index - 1], newArray[index]] = [newArray[index], newArray[index - 1]];
    } else if (direction === 'down' && index < newArray.length - 1) {
      [newArray[index + 1], newArray[index]] = [newArray[index], newArray[index + 1]];
    }
    setArray(newArray);
  };

  const handleExportConfiguration = () => {
    const effectiveTabOrder = localTabOrder.length > 0 ? localTabOrder : tabs.map((t) => t.id);
    const effectiveCoreToolsOrder =
      localCoreToolsOrder.length > 0 ? localCoreToolsOrder : coreTools.map((t) => t.id);
    const effectiveEnabledTabs =
      enabledTabIds.length > 0 ? enabledTabIds : tabs.map((t) => t.id);
    const effectiveWidgetOrder =
      widgetOrder.length > 0 ? widgetOrder : allWidgets.map((w) => w.id);

    const backup = buildConfigBackup({
      theme: isDark ? 'dark' : 'light',
      tabOrder: effectiveTabOrder,
      coreToolsOrder: effectiveCoreToolsOrder,
      enabledTabIds: effectiveEnabledTabs,
      enabledWidgetIds,
      widgetOrder: effectiveWidgetOrder,
    });

    const filename = downloadConfigBackup(backup);
    const details = [
      `Theme: ${backup.uiLayout.theme === 'dark' ? 'Dark Mode' : 'Light Mode'}`,
      `Enabled Tabs: ${backup.tabs.enabledTabIds.length}/${tabs.length || backup.tabs.enabledTabIds.length}`,
      `Dashboard Widgets: ${backup.widgets.enabledWidgetIds.length}/${allWidgets.length || backup.widgets.widgetOrder.length} enabled`,
    ];

    setBackupStatus({
      type: 'success',
      message: `Configuration exported to ${filename}.`,
      details,
    });
    showToast(`Exported configuration backup (${filename})`, 'success');
  };

  const handleTriggerRestoreDialog = () => {
    restoreInputRef.current?.click();
  };

  const handleRestoreFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;

    try {
      const text = await file.text();
      const result = parseAndValidateConfigBackup(text, {
        validTabIds: tabs.map((t) => t.id),
        validCoreToolIds: coreTools.map((c) => c.id),
        validWidgetIds: allWidgets.map((w) => w.id),
      });

      if ('error' in result) {
        setBackupStatus({
          type: 'error',
          message: result.error,
        });
        showToast(result.error, 'error');
        return;
      }

      const restored = result.config;
      if (onRestoreConfig) {
        onRestoreConfig(restored);
      } else {
        if (setTabOrder) setTabOrder(restored.uiLayout.tabOrder);
        if (setCoreToolsOrder) setCoreToolsOrder(restored.uiLayout.coreToolsOrder);
      }

      setLocalTabOrder(restored.uiLayout.tabOrder);
      setLocalCoreToolsOrder(restored.uiLayout.coreToolsOrder);

      const details = [
        `Theme applied: ${restored.uiLayout.theme === 'dark' ? 'Dark Mode' : 'Light Mode'}`,
        `Restored ${restored.tabs.enabledTabIds.length} enabled tab(s) and sidebar order`,
        `Restored ${restored.widgets.enabledWidgetIds.length} active widget(s) and dashboard layout`,
        ...result.warnings,
      ];

      setBackupStatus({
        type: 'success',
        message: `Configuration restored from "${file.name}".`,
        details,
      });
      showToast('Configuration restored successfully!', 'success');
    } catch (err: any) {
      const msg = err?.message || 'Unable to read the selected configuration file.';
      setBackupStatus({ type: 'error', message: msg });
      showToast(msg, 'error');
    }
  };

  const validateThresholds = (draft: GlobalAlertThresholds): Record<string, string> => {
    const errs: Record<string, string> = {};

    if (!Number.isFinite(draft.latencyHighMs) || draft.latencyHighMs < 1) {
      errs.latency = 'High latency threshold must be at least 1 ms.';
    } else if (
      !Number.isFinite(draft.latencyCriticalMs) ||
      draft.latencyCriticalMs <= draft.latencyHighMs
    ) {
      errs.latency = 'Critical latency threshold must be strictly greater than High latency threshold.';
    }

    if (!Number.isFinite(draft.ppsSpikeHighMultiplier) || draft.ppsSpikeHighMultiplier <= 1) {
      errs.pps = 'High PPS burst multiplier must be greater than 1.0x baseline.';
    } else if (
      !Number.isFinite(draft.ppsSpikeCriticalMultiplier) ||
      draft.ppsSpikeCriticalMultiplier <= draft.ppsSpikeHighMultiplier
    ) {
      errs.pps = 'Critical PPS burst multiplier must be strictly greater than High multiplier.';
    }

    if (
      !Number.isFinite(draft.packetLossHighPct) ||
      draft.packetLossHighPct < 1 ||
      draft.packetLossHighPct >= 100
    ) {
      errs.packetLoss = 'High packet loss must be between 1% and 99%.';
    } else if (
      !Number.isFinite(draft.packetLossCriticalPct) ||
      draft.packetLossCriticalPct <= draft.packetLossHighPct ||
      draft.packetLossCriticalPct > 100
    ) {
      errs.packetLoss = 'Critical packet loss must be greater than High packet loss and at most 100%.';
    }

    if (!Number.isFinite(draft.openRiskPortsHighCount) || draft.openRiskPortsHighCount < 1) {
      errs.openPorts = 'High exposed risky ports count must be at least 1.';
    } else if (
      !Number.isFinite(draft.openRiskPortsCriticalCount) ||
      draft.openRiskPortsCriticalCount <= draft.openRiskPortsHighCount
    ) {
      errs.openPorts = 'Critical exposed risky ports count must be strictly greater than High count.';
    }

    return errs;
  };

  const handleThresholdFieldChange = <K extends keyof GlobalAlertThresholds>(
    key: K,
    value: GlobalAlertThresholds[K]
  ) => {
    const next = { ...thresholdDraft, [key]: value };
    setThresholdDraft(next);
    setThresholdErrors(validateThresholds(next));
    setThresholdsSavedBanner(false);
  };

  const handleApplyThresholdPreset = (values: GlobalAlertThresholds, label: string) => {
    setThresholdDraft({ ...values });
    setThresholdErrors({});
    setThresholdsSavedBanner(false);
    showToast(`Loaded "${label}" threshold preset — click Save Alert Thresholds to apply.`, 'info');
  };

  const handleSaveThresholds = () => {
    const errs = validateThresholds(thresholdDraft);
    setThresholdErrors(errs);
    if (Object.keys(errs).length > 0) {
      showToast('Please fix invalid High / Critical threshold ranges before saving.', 'error');
      return;
    }
    updateAlertThresholds(thresholdDraft);
    setThresholdsSavedBanner(true);
    setTimeout(() => setThresholdsSavedBanner(false), 3500);
    showToast('Global Security Monitoring alert thresholds saved.', 'success');
  };

  const handleResetThresholds = () => {
    resetAlertThresholds();
    setThresholdErrors({});
    setThresholdsSavedBanner(false);
    showToast('Global alert thresholds restored to balanced defaults.', 'info');
  };

  return (
    <div className="space-y-6">
      {/* On-Premise Ubuntu Installation Guide (.PDF) */}
      <div
        data-testid="ubuntu-install-guide-pdf-section"
        className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4"
      >
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div>
            <h3 className="text-lg font-medium flex items-center gap-2 text-zinc-900 dark:text-zinc-100">
              <FileText size={20} className="text-emerald-600 dark:text-emerald-500" />
              On-Premise Ubuntu Installation Guide (.PDF)
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1 max-w-2xl">
              Production deployment manual for Ubuntu 22.04 LTS &amp; 24.04 LTS covering system dependencies, non-root systemd service setup, Nginx HTTPS reverse proxy, UFW firewall hardening, SQLite backups, and troubleshooting.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              data-testid="preview-ubuntu-guide-pdf-btn"
              onClick={() => setShowUbuntuPdfPreview((prev) => !prev)}
              className="px-3.5 py-2 rounded-xl border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-semibold text-zinc-700 dark:text-zinc-200 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
            >
              <Eye size={14} />
              {showUbuntuPdfPreview ? 'Hide Preview' : 'Preview PDF'}
            </button>
            <button
              type="button"
              data-testid="download-ubuntu-guide-pdf-btn"
              onClick={handleDownloadUbuntuGuidePdf}
              disabled={downloadingUbuntuPdf}
              className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
            >
              <Download size={14} />
              {downloadingUbuntuPdf ? 'Downloading...' : 'Download PDF'}
            </button>
          </div>
        </div>

        <UbuntuGuideGoogleDrivePanel />

        {showUbuntuPdfPreview && (
          <div className="rounded-xl overflow-hidden border border-zinc-200 dark:border-zinc-800 bg-zinc-100 dark:bg-zinc-950">
            <iframe
              data-testid="ubuntu-guide-pdf-iframe"
              src="/NetSec-Tool-Ubuntu-Installation-Guide.pdf"
              title="NetSec Tool On-Premise Ubuntu Installation Guide PDF"
              className="w-full h-[640px]"
            />
          </div>
        )}
      </div>

      {/* Security Monitoring: Global Alert Thresholds */}
      <div
        data-testid="global-alert-thresholds-section"
        className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-5"
      >
        <div className="flex flex-col md:flex-row md:items-start md:justify-between gap-4">
          <div>
            <h3 className="text-lg font-medium flex items-center gap-2">
              <SlidersHorizontal size={20} className="text-emerald-600 dark:text-emerald-500" />
              Global Alert Thresholds (Security Monitoring Service)
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1 max-w-2xl">
              Define global <strong className="text-amber-500">High</strong> and{' '}
              <strong className="text-red-500">Critical</strong> severity criteria for network latency, port traffic bursts, packet loss, and exposed risky ports. Changes immediately update the Dashboard Network Latency Monitor and background SIEM sensors.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {ALERT_THRESHOLD_PRESETS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                data-testid={`threshold-preset-${preset.id}`}
                onClick={() => handleApplyThresholdPreset(preset.values, preset.label)}
                title={preset.description}
                className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 border border-zinc-200 dark:border-zinc-700 transition-colors"
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {/* Network Latency RTT */}
          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Activity size={16} className="text-emerald-500" />
                <span className="text-sm font-semibold text-zinc-800 dark:text-zinc-100">
                  Network Latency RTT
                </span>
              </div>
              <span className="text-[11px] font-mono text-zinc-500">Unit: ms</span>
            </div>
            <p className="text-xs text-zinc-500 dark:text-zinc-400">
              Triggers High or Critical latency alerts when ICMP/TCP ping response times exceed these limits.
            </p>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label
                  htmlFor="threshold-latency-high"
                  className="block text-xs font-semibold text-amber-600 dark:text-amber-400 mb-1"
                >
                  High Severity (ms)
                </label>
                <input
                  id="threshold-latency-high"
                  data-testid="threshold-latency-high"
                  type="number"
                  min={1}
                  step={5}
                  value={thresholdDraft.latencyHighMs}
                  onChange={(e) =>
                    handleThresholdFieldChange('latencyHighMs', Number(e.target.value))
                  }
                  className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-sm font-mono focus:outline-none focus:border-amber-500"
                />
              </div>
              <div>
                <label
                  htmlFor="threshold-latency-critical"
                  className="block text-xs font-semibold text-red-600 dark:text-red-400 mb-1"
                >
                  Critical Severity (ms)
                </label>
                <input
                  id="threshold-latency-critical"
                  data-testid="threshold-latency-critical"
                  type="number"
                  min={2}
                  step={5}
                  value={thresholdDraft.latencyCriticalMs}
                  onChange={(e) =>
                    handleThresholdFieldChange('latencyCriticalMs', Number(e.target.value))
                  }
                  className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-sm font-mono focus:outline-none focus:border-red-500"
                />
              </div>
            </div>
            {thresholdErrors.latency && (
              <p
                data-testid="threshold-error-latency"
                className="text-xs text-red-500 flex items-center gap-1.5"
              >
                <AlertCircle size={13} className="shrink-0" />
                {thresholdErrors.latency}
              </p>
            )}
          </div>

          {/* Port Traffic Burst Multiplier */}
          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <ShieldAlert size={16} className="text-sky-500" />
                <span className="text-sm font-semibold text-zinc-800 dark:text-zinc-100">
                  Port Traffic Burst (PPS)
                </span>
              </div>
              <span className="text-[11px] font-mono text-zinc-500">Unit: × baseline</span>
            </div>
            <p className="text-xs text-zinc-500 dark:text-zinc-400">
              Classifies monitored port traffic as Spike (High) or Critical when packets/sec exceed baseline multiples.
            </p>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label
                  htmlFor="threshold-pps-high"
                  className="block text-xs font-semibold text-amber-600 dark:text-amber-400 mb-1"
                >
                  High Spike (× PPS)
                </label>
                <input
                  id="threshold-pps-high"
                  data-testid="threshold-pps-high"
                  type="number"
                  min={1.1}
                  step={0.1}
                  value={thresholdDraft.ppsSpikeHighMultiplier}
                  onChange={(e) =>
                    handleThresholdFieldChange('ppsSpikeHighMultiplier', Number(e.target.value))
                  }
                  className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-sm font-mono focus:outline-none focus:border-amber-500"
                />
              </div>
              <div>
                <label
                  htmlFor="threshold-pps-critical"
                  className="block text-xs font-semibold text-red-600 dark:text-red-400 mb-1"
                >
                  Critical Surge (× PPS)
                </label>
                <input
                  id="threshold-pps-critical"
                  data-testid="threshold-pps-critical"
                  type="number"
                  min={1.2}
                  step={0.1}
                  value={thresholdDraft.ppsSpikeCriticalMultiplier}
                  onChange={(e) =>
                    handleThresholdFieldChange('ppsSpikeCriticalMultiplier', Number(e.target.value))
                  }
                  className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-sm font-mono focus:outline-none focus:border-red-500"
                />
              </div>
            </div>
            {thresholdErrors.pps && (
              <p className="text-xs text-red-500 flex items-center gap-1.5">
                <AlertCircle size={13} className="shrink-0" />
                {thresholdErrors.pps}
              </p>
            )}
          </div>

          {/* Packet Loss Percentage */}
          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Activity size={16} className="text-violet-500" />
                <span className="text-sm font-semibold text-zinc-800 dark:text-zinc-100">
                  Target Packet Loss
                </span>
              </div>
              <span className="text-[11px] font-mono text-zinc-500">Unit: %</span>
            </div>
            <p className="text-xs text-zinc-500 dark:text-zinc-400">
              Flags degraded or unreachable monitoring targets based on cumulative probe timeout ratio.
            </p>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label
                  htmlFor="threshold-loss-high"
                  className="block text-xs font-semibold text-amber-600 dark:text-amber-400 mb-1"
                >
                  High Loss (%)
                </label>
                <input
                  id="threshold-loss-high"
                  data-testid="threshold-loss-high"
                  type="number"
                  min={1}
                  max={99}
                  step={1}
                  value={thresholdDraft.packetLossHighPct}
                  onChange={(e) =>
                    handleThresholdFieldChange('packetLossHighPct', Number(e.target.value))
                  }
                  className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-sm font-mono focus:outline-none focus:border-amber-500"
                />
              </div>
              <div>
                <label
                  htmlFor="threshold-loss-critical"
                  className="block text-xs font-semibold text-red-600 dark:text-red-400 mb-1"
                >
                  Critical Loss (%)
                </label>
                <input
                  id="threshold-loss-critical"
                  data-testid="threshold-loss-critical"
                  type="number"
                  min={2}
                  max={100}
                  step={1}
                  value={thresholdDraft.packetLossCriticalPct}
                  onChange={(e) =>
                    handleThresholdFieldChange('packetLossCriticalPct', Number(e.target.value))
                  }
                  className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-sm font-mono focus:outline-none focus:border-red-500"
                />
              </div>
            </div>
            {thresholdErrors.packetLoss && (
              <p className="text-xs text-red-500 flex items-center gap-1.5">
                <AlertCircle size={13} className="shrink-0" />
                {thresholdErrors.packetLoss}
              </p>
            )}
          </div>

          {/* Exposed High-Risk Open Ports */}
          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <ShieldAlert size={16} className="text-amber-500" />
                <span className="text-sm font-semibold text-zinc-800 dark:text-zinc-100">
                  Exposed Risky Open Ports (per Host)
                </span>
              </div>
              <span className="text-[11px] font-mono text-zinc-500">Unit: ports</span>
            </div>
            <p className="text-xs text-zinc-500 dark:text-zinc-400">
              Minimum high-risk open ports discovered on a single CIDR host during active scope scans to raise High or Critical alerts.
            </p>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label
                  htmlFor="threshold-ports-high"
                  className="block text-xs font-semibold text-amber-600 dark:text-amber-400 mb-1"
                >
                  High Count
                </label>
                <input
                  id="threshold-ports-high"
                  data-testid="threshold-ports-high"
                  type="number"
                  min={1}
                  step={1}
                  value={thresholdDraft.openRiskPortsHighCount}
                  onChange={(e) =>
                    handleThresholdFieldChange('openRiskPortsHighCount', Number(e.target.value))
                  }
                  className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-sm font-mono focus:outline-none focus:border-amber-500"
                />
              </div>
              <div>
                <label
                  htmlFor="threshold-ports-critical"
                  className="block text-xs font-semibold text-red-600 dark:text-red-400 mb-1"
                >
                  Critical Count
                </label>
                <input
                  id="threshold-ports-critical"
                  data-testid="threshold-ports-critical"
                  type="number"
                  min={2}
                  step={1}
                  value={thresholdDraft.openRiskPortsCriticalCount}
                  onChange={(e) =>
                    handleThresholdFieldChange('openRiskPortsCriticalCount', Number(e.target.value))
                  }
                  className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-sm font-mono focus:outline-none focus:border-red-500"
                />
              </div>
            </div>
            {thresholdErrors.openPorts && (
              <p className="text-xs text-red-500 flex items-center gap-1.5">
                <AlertCircle size={13} className="shrink-0" />
                {thresholdErrors.openPorts}
              </p>
            )}
          </div>
        </div>

        {/* Auto-toast toggle + Action buttons */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pt-2 border-t border-zinc-200 dark:border-zinc-800">
          <label className="flex items-center gap-3 cursor-pointer select-none">
            <input
              type="checkbox"
              data-testid="threshold-auto-toast-checkbox"
              checked={thresholdDraft.autoTriggerToastOnBreach}
              onChange={(e) =>
                handleThresholdFieldChange('autoTriggerToastOnBreach', e.target.checked)
              }
              className="w-4 h-4 rounded border-zinc-300 dark:border-zinc-700 accent-emerald-500"
            />
            <span className="text-xs text-zinc-700 dark:text-zinc-300 flex items-center gap-1.5">
              <BellRing size={14} className="text-emerald-500 shrink-0" />
              Auto-trigger real-time browser toast alerts when a High or Critical threshold is breached
            </span>
          </label>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              data-testid="reset-alert-thresholds-btn"
              onClick={handleResetThresholds}
              className="px-3.5 py-2.5 rounded-xl text-xs font-semibold bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 border border-zinc-200 dark:border-zinc-700 flex items-center gap-1.5 transition-colors"
            >
              <RotateCcw size={14} />
              Reset Defaults
            </button>
            <button
              type="button"
              data-testid="save-alert-thresholds-btn"
              onClick={handleSaveThresholds}
              disabled={Object.keys(thresholdErrors).length > 0}
              className="px-4 py-2.5 rounded-xl text-xs font-bold bg-emerald-500 hover:bg-emerald-600 disabled:opacity-50 disabled:cursor-not-allowed text-white dark:text-zinc-950 flex items-center gap-1.5 transition-colors shadow-sm"
            >
              <Save size={15} />
              {thresholdsSavedBanner ? 'Thresholds Saved!' : 'Save Alert Thresholds'}
            </button>
          </div>
        </div>
      </div>

      {/* Backup & Restore Configuration */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
        <div className="flex flex-col md:flex-row md:items-start md:justify-between gap-4 mb-5">
          <div>
            <h3 className="text-lg font-medium flex items-center gap-2">
              <HardDrive size={20} className="text-emerald-600 dark:text-emerald-500" />
              Backup Configuration
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1 max-w-2xl">
              Export your current UI layout, theme preference, enabled sidebar tabs, shortcut ordering, and dashboard widget settings to a JSON file, or restore them from a previous backup.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={handleExportConfiguration}
              data-testid="export-config-btn"
              className="bg-emerald-500 hover:bg-emerald-600 text-white dark:text-zinc-950 font-semibold px-4 py-2.5 rounded-xl text-sm transition-colors flex items-center gap-2 shadow-sm"
            >
              <Download size={16} />
              Export JSON
            </button>

            <button
              type="button"
              onClick={handleTriggerRestoreDialog}
              data-testid="restore-config-btn"
              className="bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-100 border border-zinc-200 dark:border-zinc-700 font-semibold px-4 py-2.5 rounded-xl text-sm transition-colors flex items-center gap-2"
            >
              <Upload size={16} />
              Restore
            </button>

            <input
              ref={restoreInputRef}
              type="file"
              accept=".json,application/json"
              onChange={handleRestoreFileChange}
              data-testid="restore-config-input"
              className="hidden"
              aria-label="Import configuration backup JSON file"
            />
          </div>
        </div>

        {/* Current Snapshot Summary */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mb-4">
          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
              UI Layout &amp; Theme
            </div>
            <div className="text-sm font-semibold text-zinc-800 dark:text-zinc-100 mt-1">
              {isDark ? 'Dark Theme' : 'Light Theme'}
            </div>
            <div className="text-xs text-zinc-500 mt-0.5">
              {localTabOrder.length || tabs.length} sidebar items &middot; {localCoreToolsOrder.length || coreTools.length} shortcuts
            </div>
          </div>

          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
              Enabled Tabs
            </div>
            <div className="text-sm font-semibold text-zinc-800 dark:text-zinc-100 mt-1">
              {enabledTabIds.length} / {tabs.length} Active
            </div>
            <div className="text-xs text-zinc-500 mt-0.5">
              Sidebar visibility &amp; custom ordering
            </div>
          </div>

          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
              Dashboard Widgets
            </div>
            <div className="text-sm font-semibold text-zinc-800 dark:text-zinc-100 mt-1">
              {enabledWidgetIds.length} / {allWidgets.length} Active
            </div>
            <div className="text-xs text-zinc-500 mt-0.5">
              Widget visibility &amp; drag-and-drop order
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2 text-xs text-zinc-500 dark:text-zinc-400">
          <FileJson size={14} className="shrink-0 text-emerald-500" />
          <span>
            Sensitive credentials (API keys and SMTP passwords) are intentionally excluded from configuration backups.
          </span>
        </div>

        {backupStatus && (
          <div
            role="status"
            data-testid="backup-status-banner"
            className={`mt-4 rounded-xl p-4 border text-sm flex items-start gap-3 ${
              backupStatus.type === 'success'
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-700 dark:text-emerald-300'
                : 'bg-red-500/10 border-red-500/30 text-red-700 dark:text-red-300'
            }`}
          >
            {backupStatus.type === 'success' ? (
              <CheckCircle2 size={18} className="mt-0.5 shrink-0" />
            ) : (
              <AlertCircle size={18} className="mt-0.5 shrink-0" />
            )}
            <div className="space-y-1 min-w-0">
              <p className="font-medium">{backupStatus.message}</p>
              {backupStatus.details && backupStatus.details.length > 0 && (
                <ul className="text-xs opacity-90 list-disc list-inside space-y-0.5">
                  {backupStatus.details.map((line, i) => (
                    <li key={i}>{line}</li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}
      </div>

      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
        <h3 className="text-lg font-medium mb-4 flex items-center gap-2">
          <Key size={20} className="text-emerald-600 dark:text-emerald-500" />
          API Key Management
        </h3>
        
        <div className="bg-amber-500/10 border border-amber-500/20 text-amber-700 dark:text-amber-400 rounded-xl p-4 text-sm mb-6 flex items-start gap-3">
          <ShieldAlert size={18} className="mt-0.5 shrink-0" />
          <p>
            <strong>Security Notice:</strong> These keys are stored locally in your browser's <code className="bg-amber-500/20 px-1 rounded">localStorage</code>. 
            They are only sent to the backend server when you actively perform a lookup that requires them. 
            Clear them if you are using a shared computer.
          </p>
        </div>

        <div className="space-y-5 max-w-2xl">
          <div>
            <label className="block text-sm font-medium text-zinc-700 dark:text-zinc-300 mb-1">
              VirusTotal API Key
            </label>
            <p className="text-xs text-zinc-500 mb-2">Used for domain and URL reputation lookups in the Web Analysis tool.</p>
            <input
              type="password"
              value={vtKey}
              onChange={(e) => setVtKey(e.target.value)}
              placeholder="Enter your VirusTotal API key"
              className={`w-full bg-zinc-50 dark:bg-zinc-950 border ${errors.vtKey ? 'border-red-500' : 'border-zinc-200 dark:border-zinc-800'} rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors`}
            />
            {errors.vtKey && <p className="text-xs text-red-500 mt-1">{errors.vtKey}</p>}
          </div>
          
          <div>
            <label className="block text-sm font-medium text-zinc-700 dark:text-zinc-300 mb-1">
              Shodan API Key
            </label>
            <p className="text-xs text-zinc-500 mb-2">Used for IP host information and vulnerability lookups in the Web Analysis tool.</p>
            <input
              type="password"
              value={shodanKey}
              onChange={(e) => setShodanKey(e.target.value)}
              placeholder="Enter your Shodan API key"
              className={`w-full bg-zinc-50 dark:bg-zinc-950 border ${errors.shodanKey ? 'border-red-500' : 'border-zinc-200 dark:border-zinc-800'} rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors`}
            />
            {errors.shodanKey && <p className="text-xs text-red-500 mt-1">{errors.shodanKey}</p>}
          </div>

          <div>
            <label className="block text-sm font-medium text-zinc-700 dark:text-zinc-300 mb-1">
              WPScan API Key
            </label>
            <p className="text-xs text-zinc-500 mb-2">Used for WordPress core, plugin, and theme vulnerability lookups in the WP Scanner tool.</p>
            <input
              type="password"
              value={wpScanKey}
              onChange={(e) => setWpScanKey(e.target.value)}
              placeholder="Enter your WPScan API key"
              className={`w-full bg-zinc-50 dark:bg-zinc-950 border ${errors.wpScanKey ? 'border-red-500' : 'border-zinc-200 dark:border-zinc-800'} rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors`}
            />
            {errors.wpScanKey && <p className="text-xs text-red-500 mt-1">{errors.wpScanKey}</p>}
          </div>

          <div className="pt-4">
            <button
              onClick={handleSave}
              className="bg-emerald-500 hover:bg-emerald-600 text-white dark:text-zinc-950 font-medium px-6 py-3 rounded-xl transition-colors flex items-center justify-center gap-2"
            >
              <Save size={18} />
              {saved ? 'Saved Successfully!' : 'Save Settings'}
            </button>
          </div>
        </div>
      </div>

      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
        <h3 className="text-lg font-medium mb-4 flex items-center gap-2">
          <Mail size={20} className="text-emerald-600 dark:text-emerald-500" />
          Packet / SMTP Sender Defaults
        </h3>
        
        <div className="space-y-5 max-w-2xl">
          <div>
            <label className="block text-sm font-medium text-zinc-700 dark:text-zinc-300 mb-1">
              Default Target URL
            </label>
            <input
              type="text"
              value={packetSenderUrl}
              onChange={(e) => setPacketSenderUrl(e.target.value)}
              placeholder="smtp://smtp.example.com:587"
              className={`w-full bg-zinc-50 dark:bg-zinc-950 border ${errors.packetSenderUrl ? 'border-red-500' : 'border-zinc-200 dark:border-zinc-800'} rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors`}
            />
            {errors.packetSenderUrl && <p className="text-xs text-red-500 mt-1">{errors.packetSenderUrl}</p>}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-sm font-medium text-zinc-700 dark:text-zinc-300 mb-1">
                Auth Username
              </label>
              <input
                type="text"
                value={packetSenderUsername}
                onChange={(e) => setPacketSenderUsername(e.target.value)}
                placeholder="Username"
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
              />
            </div>
            <div>
              <label className="block text-sm font-medium text-zinc-700 dark:text-zinc-300 mb-1">
                Auth Password
              </label>
              <input
                type="password"
                value={packetSenderPassword}
                onChange={(e) => setPacketSenderPassword(e.target.value)}
                placeholder="Password"
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
              />
            </div>
          </div>

          <div>
            <label className="block text-sm font-medium text-zinc-700 dark:text-zinc-300 mb-1">
              Default Packet Content / Email Body
            </label>
            <textarea
              value={packetSenderContent}
              onChange={(e) => setPacketSenderContent(e.target.value)}
              rows={3}
              className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors font-mono"
            />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-sm font-medium text-zinc-700 dark:text-zinc-300 mb-1">
                Transmission Interval (ms)
              </label>
              <input
                type="number"
                value={packetSenderInterval}
                onChange={(e) => setPacketSenderInterval(e.target.value)}
                min="100"
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
              />
            </div>
            <div>
              <label className="block text-sm font-medium text-zinc-700 dark:text-zinc-300 mb-1">
                Transmission Count
              </label>
              <input
                type="number"
                value={packetSenderCount}
                onChange={(e) => setPacketSenderCount(e.target.value)}
                min="1"
                max="20"
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
              />
            </div>
          </div>

          <div className="pt-4">
            <button
              onClick={handleSave}
              className="bg-emerald-500 hover:bg-emerald-600 text-white dark:text-zinc-950 font-medium px-6 py-3 rounded-xl transition-colors flex items-center justify-center gap-2"
            >
              <Save size={18} />
              {saved ? 'Saved Successfully!' : 'Save Settings'}
            </button>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Menu Sorting */}
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
          <h3 className="text-lg font-medium mb-4 flex items-center gap-2">
            <Menu size={20} className="text-emerald-600 dark:text-emerald-500" />
            Sidebar Menu Order
          </h3>
          <p className="text-xs text-zinc-500 mb-4">Reorder the tools as they appear in the left sidebar.</p>
          
          <div className="space-y-2">
            {localTabOrder.map((id, index) => {
              const tab = tabs.find(t => t.id === id);
              if (!tab) return null;
              const Icon = tab.icon;
              return (
                <div key={id} className="flex items-center justify-between bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 p-3 rounded-xl">
                  <div className="flex items-center gap-3">
                    <Icon size={16} className="text-zinc-400" />
                    <span className="text-sm font-medium text-zinc-700 dark:text-zinc-300">{tab.name}</span>
                  </div>
                  <div className="flex items-center gap-1">
                    <button 
                      onClick={() => moveItem(localTabOrder, setLocalTabOrder, index, 'up')}
                      disabled={index === 0}
                      className="p-1.5 text-zinc-400 hover:text-emerald-500 hover:bg-zinc-200 dark:hover:bg-zinc-800 rounded-lg disabled:opacity-30 disabled:hover:bg-transparent"
                    >
                      <ArrowUp size={16} />
                    </button>
                    <button 
                      onClick={() => moveItem(localTabOrder, setLocalTabOrder, index, 'down')}
                      disabled={index === localTabOrder.length - 1}
                      className="p-1.5 text-zinc-400 hover:text-emerald-500 hover:bg-zinc-200 dark:hover:bg-zinc-800 rounded-lg disabled:opacity-30 disabled:hover:bg-transparent"
                    >
                      <ArrowDown size={16} />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Dashboard Shortcuts Sorting */}
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
          <h3 className="text-lg font-medium mb-4 flex items-center gap-2">
            <LayoutDashboard size={20} className="text-emerald-600 dark:text-emerald-500" />
            Dashboard Shortcuts
          </h3>
          <p className="text-xs text-zinc-500 mb-4">Reorder the main tool cards on the dashboard.</p>
          
          <div className="space-y-2">
            {localCoreToolsOrder.map((id, index) => {
              const tool = coreTools.find(t => t.id === id);
              if (!tool) return null;
              const Icon = tool.icon;
              return (
                <div key={id} className="flex items-center justify-between bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 p-3 rounded-xl">
                  <div className="flex items-center gap-3">
                    <Icon size={16} className="text-zinc-400" />
                    <span className="text-sm font-medium text-zinc-700 dark:text-zinc-300">{tool.name}</span>
                  </div>
                  <div className="flex items-center gap-1">
                    <button 
                      onClick={() => moveItem(localCoreToolsOrder, setLocalCoreToolsOrder, index, 'up')}
                      disabled={index === 0}
                      className="p-1.5 text-zinc-400 hover:text-emerald-500 hover:bg-zinc-200 dark:hover:bg-zinc-800 rounded-lg disabled:opacity-30 disabled:hover:bg-transparent"
                    >
                      <ArrowUp size={16} />
                    </button>
                    <button 
                      onClick={() => moveItem(localCoreToolsOrder, setLocalCoreToolsOrder, index, 'down')}
                      disabled={index === localCoreToolsOrder.length - 1}
                      className="p-1.5 text-zinc-400 hover:text-emerald-500 hover:bg-zinc-200 dark:hover:bg-zinc-800 rounded-lg disabled:opacity-30 disabled:hover:bg-transparent"
                    >
                      <ArrowDown size={16} />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}
