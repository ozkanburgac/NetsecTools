import React, { useState, useMemo, useEffect, useRef } from 'react';
import {
  Terminal,
  Loader2,
  AlertTriangle,
  Download,
  History,
  Table,
  FileText,
  Monitor,
  Activity,
  Server,
  Network,
  ArrowLeft,
  Search,
  Filter,
  Bookmark,
  ChevronDown,
  Plus,
  Trash2,
  Check,
  RotateCcw,
  Sliders,
  Copy,
  Square,
  ShieldAlert,
  Info,
  CheckCircle2,
  XCircle,
  Clock,
  GitCompare,
  BookmarkPlus,
  Minus,
  LayoutGrid,
  CalendarClock,
} from 'lucide-react';
import { useScanHistory } from '../hooks/useScanHistory';
import { downloadJson, downloadCsv } from '../utils/export';
import { parseNmapOutput, NmapHostResult, NmapPort } from '../utils/nmapParser';
import {
  SavedNmapSnapshot,
  loadSavedNmapSnapshots,
  persistSavedNmapSnapshots,
  compareNmapScans,
  getHostComparisonKey,
  PortDiffChange,
} from '../utils/nmapDiff';
import NmapScanComparePanel from './NmapScanComparePanel';
import NmapHostSummaryCards from './NmapHostSummaryCards';
import NmapVulnAuditPanel, {
  NmapVulnAuditReport,
  VulnAuditProgressState,
  VulnAuditTargetPort,
  VulnSeverity,
} from './NmapVulnAuditPanel';
import NmapScanSchedulerPanel, {
  ScheduledNmapScan,
  ScheduledNmapScanConfig,
  ScheduleProfileOption,
  loadScheduledNmapScans,
  persistScheduledNmapScans,
} from './NmapScanSchedulerPanel';
import { isValidTarget } from '../utils/validation';
import { getApiUrl } from '../utils/api';
import { useToast } from './Toast';
import { clsx } from 'clsx';
import ReconScannerBar from './ReconScannerBar';

export interface NmapScanMeta {
  engine: 'nmap-binary' | 'node-tcp-probe';
  command: string;
  elapsedSeconds: number;
  hostsTotal: number;
  hostsUp: number;
  hostsDown: number;
  portsScannedPerHost: number;
  openPortsTotal: number;
  filteredPortsTotal: number;
  closedPortsTotal: number;
  notes: string[];
}

export interface NmapScanTemplate {
  id: string;
  name: string;
  description?: string;
  scanTypes: string[];
  customFlags: string;
  portSpec?: string;
  topPorts?: string;
  timingTemplate: string;
  minRate: string;
  maxRate: string;
  maxRetries?: string;
  hostTimeout?: string;
  versionIntensity?: string;
  nseScripts?: string[];
  skipHostDiscovery?: boolean;
  noDnsResolution?: boolean;
  openOnly?: boolean;
  showReason?: boolean;
  isBuiltIn?: boolean;
  createdAt?: string;
}

type TcpTechnique = 'connect' | 'syn' | 'null' | 'fin' | 'xmas';
type PortStateFilter = 'all' | 'open' | 'filtered' | 'closed';
type ScanPhase = 'init' | 'discovery' | 'ports' | 'banners' | 'complete';

interface LivePortDiscovery {
  host: string;
  port: number;
  service: string;
  foundAtSec: string;
}

interface ScanProgressState {
  status: 'idle' | 'running' | 'complete' | 'cancelled';
  percent: number;
  phase: ScanPhase;
  message: string;
  currentHost?: string;
  hostIndex: number;
  hostsTotal: number;
  portsProbed: number;
  portsTotal: number;
  openFound: number;
  filteredFound: number;
  closedFound: number;
  liveDiscoveries: LivePortDiscovery[];
}

const INITIAL_PROGRESS_STATE: ScanProgressState = {
  status: 'idle',
  percent: 0,
  phase: 'init',
  message: '',
  currentHost: undefined,
  hostIndex: 0,
  hostsTotal: 0,
  portsProbed: 0,
  portsTotal: 0,
  openFound: 0,
  filteredFound: 0,
  closedFound: 0,
  liveDiscoveries: [],
};

const INITIAL_VULN_PROGRESS: VulnAuditProgressState = {
  status: 'idle',
  percent: 0,
  completedPorts: 0,
  totalPorts: 0,
  findingsSoFar: 0,
  message: '',
};

function extractOpenTargetsFromHosts(hosts: NmapHostResult[]): VulnAuditTargetPort[] {
  const list: VulnAuditTargetPort[] = [];
  for (const h of hosts) {
    const cleanHost = (h.hostname || h.ip || h.host.replace(/\s*\([^)]*\)\s*$/, '')).trim();
    if (!cleanHost) continue;
    for (const p of h.ports) {
      if (p.state === 'open') {
        list.push({
          host: cleanHost,
          ip: h.ip,
          port: p.port,
          protocol: p.protocol || 'tcp',
          service: p.service || 'unknown',
          version: p.version,
        });
      }
    }
  }
  return list;
}

const SCAN_PIPELINE_STAGES: Array<{ id: Exclude<ScanPhase, 'complete'>; label: string }> = [
  { id: 'init', label: 'Initialize' },
  { id: 'discovery', label: 'Host Discovery' },
  { id: 'ports', label: 'Port Probing' },
  { id: 'banners', label: 'Service & TLS Audit' },
];

function formatElapsedMs(ms: number): string {
  const totalSec = Math.max(0, ms / 1000);
  if (totalSec < 60) return `${totalSec.toFixed(1)}s`;
  const mins = Math.floor(totalSec / 60);
  const remSec = Math.floor(totalSec % 60);
  return `${mins}m ${String(remSec).padStart(2, '0')}s`;
}

const TEMPLATES_STORAGE_KEY = 'nmap_scan_templates_v1';

const PORT_PRESETS = [
  { id: 'fast30', label: 'Fast Top 30', portSpec: '', topPorts: '30' },
  { id: 'top100', label: 'Top 100 (-F)', portSpec: '', topPorts: '100' },
  { id: 'web', label: 'Web & TLS', portSpec: '80,443,8000,8080,8443,8888,9443', topPorts: '' },
  { id: 'remote', label: 'Remote & Mail', portSpec: '21,22,23,25,110,143,465,587,993,995,3389,5900', topPorts: '' },
  { id: 'databases', label: 'Databases & Cache', portSpec: '1433,1521,3306,5432,5984,6379,9200,11211,27017', topPorts: '' },
  { id: 'range1000', label: 'Ports 1-1000', portSpec: '1-1000', topPorts: '' },
];

const NSE_SCRIPT_OPTIONS = [
  { id: 'default', label: 'default', hint: 'Standard safe banner, title, and TLS cert checks' },
  { id: 'http-title', label: 'http-title', hint: 'Fetch HTML page title from HTTP/HTTPS services' },
  { id: 'http-headers', label: 'http-headers', hint: 'Extract Server and X-Powered-By response headers' },
  { id: 'http-security-headers', label: 'http-security-headers', hint: 'Audit HSTS, CSP, X-Frame-Options, XCTO' },
  { id: 'ssl-cert', label: 'ssl-cert', hint: 'Inspect TLS protocol, cipher, issuer, SANs, expiry' },
  { id: 'ssh-banner', label: 'ssh-banner', hint: 'Capture OpenSSH/SSH server protocol banner' },
  { id: 'banner', label: 'banner', hint: 'Grab raw greeting banners on open TCP ports' },
  { id: 'vuln', label: 'vuln', hint: 'Passive checks for cleartext services, weak TLS, missing HSTS' },
];

const DEFAULT_SCAN_TEMPLATES: NmapScanTemplate[] = [
  {
    id: 'builtin-quick-scan',
    name: 'Quick Scan',
    description: 'Fast top-100 TCP port discovery using aggressive -T4 -F timing',
    scanTypes: ['connect', 'fast'],
    portSpec: '',
    topPorts: '',
    customFlags: '',
    timingTemplate: '4',
    minRate: '',
    maxRate: '',
    maxRetries: '1',
    hostTimeout: '30',
    versionIntensity: '5',
    nseScripts: [],
    skipHostDiscovery: false,
    noDnsResolution: false,
    openOnly: true,
    showReason: true,
    isBuiltIn: true,
  },
  {
    id: 'builtin-intense-all-tcp',
    name: 'Intense Scan (All TCP Ports)',
    description: 'Full 1-65535 TCP sweep with OS detection, version probing, and default scripts',
    scanTypes: ['connect', 'intense', 'version', 'os'],
    portSpec: '1-65535',
    topPorts: '',
    customFlags: '',
    timingTemplate: '4',
    minRate: '',
    maxRate: '',
    maxRetries: '1',
    hostTimeout: '120',
    versionIntensity: '7',
    nseScripts: ['default'],
    skipHostDiscovery: false,
    noDnsResolution: false,
    openOnly: false,
    showReason: true,
    isBuiltIn: true,
  },
  {
    id: 'builtin-ping-scan',
    name: 'Ping Scan',
    description: 'Fast host liveness discovery (-sn) without full port scanning',
    scanTypes: ['ping'],
    portSpec: '',
    topPorts: '',
    customFlags: '',
    timingTemplate: '4',
    minRate: '',
    maxRate: '',
    maxRetries: '1',
    hostTimeout: '30',
    versionIntensity: '5',
    nseScripts: [],
    skipHostDiscovery: false,
    noDnsResolution: false,
    openOnly: false,
    showReason: true,
    isBuiltIn: true,
  },
  {
    id: 'builtin-quick-scan-plus',
    name: 'Quick Scan Plus',
    description: 'Fast -F port sweep paired with service version and OS fingerprinting',
    scanTypes: ['connect', 'version', 'os', 'fast'],
    portSpec: '',
    topPorts: '',
    customFlags: '',
    timingTemplate: '4',
    minRate: '',
    maxRate: '',
    maxRetries: '1',
    hostTimeout: '45',
    versionIntensity: '5',
    nseScripts: ['default'],
    skipHostDiscovery: false,
    noDnsResolution: false,
    openOnly: false,
    showReason: true,
    isBuiltIn: true,
  },
  {
    id: 'builtin-regular-scan',
    name: 'Regular Scan',
    description: 'Balanced default -T3 TCP scan across the top 1,000 common ports',
    scanTypes: ['connect'],
    portSpec: '',
    topPorts: '1000',
    customFlags: '',
    timingTemplate: '3',
    minRate: '',
    maxRate: '',
    maxRetries: '1',
    hostTimeout: '60',
    versionIntensity: '5',
    nseScripts: [],
    skipHostDiscovery: false,
    noDnsResolution: false,
    openOnly: false,
    showReason: true,
    isBuiltIn: true,
  },
  {
    id: 'builtin-accurate-web-tls',
    name: 'Web & TLS Deep Audit',
    description: 'Version detection, HTTP headers, security headers, and TLS cert inspection',
    scanTypes: ['connect', 'version'],
    portSpec: '80,443,8080,8443',
    topPorts: '',
    customFlags: '',
    timingTemplate: '4',
    minRate: '',
    maxRate: '',
    maxRetries: '1',
    hostTimeout: '45',
    versionIntensity: '7',
    nseScripts: ['http-title', 'http-headers', 'http-security-headers', 'ssl-cert', 'vuln'],
    skipHostDiscovery: false,
    noDnsResolution: false,
    openOnly: false,
    showReason: true,
    isBuiltIn: true,
  },
  {
    id: 'builtin-vuln-scan',
    name: 'Passive Security & Banner Audit',
    description: 'Service version detection with TLS/HTTP/cleartext passive security scripts',
    scanTypes: ['connect', 'version'],
    portSpec: '21,22,23,25,80,443,3306,3389,6379,8080,8443',
    topPorts: '',
    customFlags: '',
    timingTemplate: '4',
    minRate: '',
    maxRate: '',
    maxRetries: '2',
    hostTimeout: '60',
    versionIntensity: '8',
    nseScripts: ['default', 'vuln', 'banner'],
    skipHostDiscovery: false,
    noDnsResolution: false,
    openOnly: false,
    showReason: true,
    isBuiltIn: true,
  },
  {
    id: 'builtin-stealth-syn',
    name: 'Stealth SYN & OS (Polite)',
    description: 'Polite -T2 timing SYN probe with OS/stack fingerprinting and rate cap',
    scanTypes: ['syn', 'os', 'version'],
    portSpec: '',
    topPorts: '30',
    customFlags: '',
    timingTemplate: '2',
    minRate: '',
    maxRate: '200',
    maxRetries: '2',
    hostTimeout: '90',
    versionIntensity: '5',
    nseScripts: [],
    skipHostDiscovery: false,
    noDnsResolution: false,
    openOnly: true,
    showReason: true,
    isBuiltIn: true,
  },
  {
    id: 'builtin-firewall-pn',
    name: 'Firewalled Host Probe (-Pn)',
    description: 'Skip ping discovery for hosts blocking ICMP and inspect reason codes',
    scanTypes: ['connect', 'version'],
    portSpec: '22,53,80,443,445,3389,8080,8443',
    topPorts: '',
    customFlags: '',
    timingTemplate: '3',
    minRate: '',
    maxRate: '',
    maxRetries: '2',
    hostTimeout: '60',
    versionIntensity: '6',
    nseScripts: ['default'],
    skipHostDiscovery: true,
    noDnsResolution: false,
    openOnly: false,
    showReason: true,
    isBuiltIn: true,
  },
];

const HIGH_EXPOSURE_PORTS = new Set([21, 23, 135, 139, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017]);
const CAUTION_PORTS = new Set([22, 25, 110, 143, 8080, 8000, 8888, 2222, 10000]);

function getPortExposure(port: NmapPort): { level: 'high' | 'caution' | 'standard'; label: string } {
  if (port.state !== 'open') return { level: 'standard', label: 'Closed/Filtered' };
  const hasFinding = port.scripts?.some((s) => s.output.some((l) => l.startsWith('FINDING:')));
  if (hasFinding || HIGH_EXPOSURE_PORTS.has(port.port)) {
    return { level: 'high', label: 'High Exposure' };
  }
  if (CAUTION_PORTS.has(port.port)) {
    return { level: 'caution', label: 'Review Access' };
  }
  return { level: 'standard', label: 'Standard' };
}

function validateClientPortSpec(spec: string): string | null {
  const trimmed = spec.trim();
  if (!trimmed || trimmed === '-') return null;
  const parts = trimmed.split(',').map((s) => s.trim()).filter(Boolean);
  for (const part of parts) {
    const clean = part.replace(/^(T|U):/i, '');
    if (/^\d+$/.test(clean)) {
      const n = parseInt(clean, 10);
      if (n < 1 || n > 65535) return `Port ${n} is outside 1-65535.`;
    } else if (/^\d+-\d+$/.test(clean)) {
      const [a, b] = clean.split('-').map((x) => parseInt(x, 10));
      if (a < 1 || b > 65535 || a > b) return `Invalid port range "${part}".`;
    } else {
      return `Invalid port token "${part}". Use comma-separated ports or ranges (e.g. 22,80,443,8000-8080).`;
    }
  }
  return null;
}

function buildFlagsPreview(params: {
  scanTypes: string[];
  portSpec: string;
  topPorts: string;
  customFlags: string;
  timingTemplate: string;
  minRate: string;
  maxRate: string;
  maxRetries: string;
  hostTimeout: string;
  versionIntensity: string;
  nseScripts: string[];
  skipHostDiscovery: boolean;
  noDnsResolution: boolean;
  openOnly: boolean;
  showReason: boolean;
}): string {
  const parts: string[] = [];
  if (params.timingTemplate) parts.push(`-T${params.timingTemplate}`);
  if (params.minRate) parts.push(`--min-rate ${params.minRate}`);
  if (params.maxRate) parts.push(`--max-rate ${params.maxRate}`);
  if (params.maxRetries !== '') parts.push(`--max-retries ${params.maxRetries}`);
  if (params.hostTimeout) parts.push(`--host-timeout ${params.hostTimeout}s`);
  if (params.skipHostDiscovery) parts.push('-Pn');
  if (params.noDnsResolution) parts.push('-n');
  if (params.openOnly) parts.push('--open');
  if (params.showReason) parts.push('--reason');

  if (params.scanTypes.includes('ping')) {
    parts.push('-sn');
  } else {
    if (params.scanTypes.includes('syn')) parts.push('-sS');
    else if (params.scanTypes.includes('null')) parts.push('-sN');
    else if (params.scanTypes.includes('fin')) parts.push('-sF');
    else if (params.scanTypes.includes('xmas')) parts.push('-sX');
    else if (params.scanTypes.includes('connect')) parts.push('-sT');

    if (params.scanTypes.includes('udp')) parts.push('-sU');
    if (params.scanTypes.includes('intense')) parts.push('-A -v');
    if (params.scanTypes.includes('os')) parts.push('-O');
    if (params.scanTypes.includes('version')) {
      parts.push('-sV');
      if (params.versionIntensity && params.versionIntensity !== '5') {
        parts.push(`--version-intensity ${params.versionIntensity}`);
      }
    }
    if (params.scanTypes.includes('ssh')) parts.push('-sV --script ssh*');

    if (params.portSpec.trim()) {
      parts.push(`-p ${params.portSpec.trim()}`);
    } else if (params.topPorts.trim()) {
      parts.push(`--top-ports ${params.topPorts.trim()}`);
    } else if (params.scanTypes.includes('fast')) {
      parts.push('-F');
    } else if (params.scanTypes.includes('ports')) {
      parts.push('-p 1-1000');
    }
  }

  if (params.nseScripts.length > 0) {
    parts.push(`--script ${params.nseScripts.join(',')}`);
  }
  if (params.scanTypes.includes('custom') && params.customFlags.trim()) {
    parts.push(params.customFlags.trim());
  }
  return parts.length > 0 ? parts.join(' ') : '-sT -T4';
}

export default function NmapScanner({
  initialTarget,
  onPivotTool,
}: {
  initialTarget?: string | null;
  onPivotTool?: (toolId: string, target?: string) => void;
}) {
  const [target, setTarget] = useState(initialTarget || 'scanme.nmap.org');

  // Core scan mode & technique
  const [tcpTechnique, setTcpTechnique] = useState<TcpTechnique>('connect');
  const [scanTypesSelected, setScanTypesSelected] = useState<string[]>(['connect', 'version']);
  const [portSpec, setPortSpec] = useState('');
  const [topPorts, setTopPorts] = useState('30');
  const [customFlags, setCustomFlags] = useState('');

  // Timing, rate & accuracy controls
  const [timingTemplate, setTimingTemplate] = useState('4');
  const [minRate, setMinRate] = useState('');
  const [maxRate, setMaxRate] = useState('');
  const [maxRetries, setMaxRetries] = useState('1');
  const [hostTimeout, setHostTimeout] = useState('45');
  const [versionIntensity, setVersionIntensity] = useState('6');
  const [nseScripts, setNseScripts] = useState<string[]>(['default']);

  // Discovery & output flags
  const [skipHostDiscovery, setSkipHostDiscovery] = useState(false);
  const [noDnsResolution, setNoDnsResolution] = useState(false);
  const [openOnly, setOpenOnly] = useState(false);
  const [showReason, setShowReason] = useState(true);
  const [autoRunVulnAudit, setAutoRunVulnAudit] = useState(false);
  const [showAdvancedPanel, setShowAdvancedPanel] = useState(false);

  // Runtime state
  const [showHistory, setShowHistory] = useState(false);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<{ target: string; output: string; date: string; meta?: NmapScanMeta } | null>(null);
  const [error, setError] = useState('');
  const [viewMode, setViewMode] = useState<'parsed' | 'cards' | 'compare' | 'vuln' | 'raw'>('parsed');
  const [copiedCmd, setCopiedCmd] = useState(false);
  const abortControllerRef = useRef<AbortController | null>(null);

  // Follow-up Vulnerability Detection state
  const [vulnAuditReport, setVulnAuditReport] = useState<NmapVulnAuditReport | null>(null);
  const [vulnAuditProgress, setVulnAuditProgress] = useState<VulnAuditProgressState>(INITIAL_VULN_PROGRESS);
  const [vulnAuditError, setVulnAuditError] = useState('');
  const [vulnAuditPortFilter, setVulnAuditPortFilter] = useState<number | null>(null);
  const vulnAbortControllerRef = useRef<AbortController | null>(null);

  // Saved Baseline Snapshots & Diff Comparison state
  const [savedSnapshots, setSavedSnapshots] = useState<SavedNmapSnapshot[]>(() => loadSavedNmapSnapshots());
  const [selectedBaselineId, setSelectedBaselineId] = useState<string | null>(null);
  const [showSaveBaselineForm, setShowSaveBaselineForm] = useState(false);
  const [baselineLabelInput, setBaselineLabelInput] = useState('');

  // Template Manager state
  const [customTemplates, setCustomTemplates] = useState<NmapScanTemplate[]>(() => {
    try {
      const raw = localStorage.getItem(TEMPLATES_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) return parsed;
      }
    } catch (e) {
      console.error('Failed to load Nmap templates', e);
    }
    return [];
  });
  const [showTemplateDropdown, setShowTemplateDropdown] = useState(false);
  const [showSaveTemplateForm, setShowSaveTemplateForm] = useState(false);
  const [newTemplateName, setNewTemplateName] = useState('');
  const [newTemplateDesc, setNewTemplateDesc] = useState('');
  const [activeTemplateId, setActiveTemplateId] = useState<string | null>(null);
  const templateDropdownRef = useRef<HTMLDivElement>(null);

  const [scanProgress, setScanProgress] = useState<ScanProgressState>(INITIAL_PROGRESS_STATE);
  const [elapsedMs, setElapsedMs] = useState(0);
  const scanStartMsRef = useRef<number | null>(null);

  // Recurring Scan Scheduler state
  const [showScheduler, setShowScheduler] = useState(false);
  const [scheduledScans, setScheduledScans] = useState<ScheduledNmapScan[]>(() => loadScheduledNmapScans());
  const [schedulerNowMs, setSchedulerNowMs] = useState(() => Date.now());
  const loadingRef = useRef(loading);
  const scheduledScansRef = useRef(scheduledScans);
  const executeNmapScanRef = useRef<
    (override?: {
      target: string;
      config: ScheduledNmapScanConfig;
      scheduleId?: string;
      scheduleLabel?: string;
    }) => Promise<void>
  >(async () => {});

  // Multi-host & single-host result filters
  const [selectedHostIndex, setSelectedHostIndex] = useState<number | 'all'>('all');
  const [hostSearchTerm, setHostSearchTerm] = useState('');
  const [filterActiveOnly, setFilterActiveOnly] = useState(false);
  const [portSearchTerm, setPortSearchTerm] = useState('');
  const [portStateFilter, setPortStateFilter] = useState<PortStateFilter>('all');

  const { history, addToHistory, clearHistory } = useScanHistory('nmap');
  const { showToast } = useToast();

  useEffect(() => {
    if (initialTarget) {
      setTarget(initialTarget);
    }
  }, [initialTarget]);

  useEffect(() => {
    try {
      localStorage.setItem(TEMPLATES_STORAGE_KEY, JSON.stringify(customTemplates));
    } catch (e) {
      console.error('Failed to persist Nmap templates', e);
    }
  }, [customTemplates]);

  useEffect(() => {
    persistSavedNmapSnapshots(savedSnapshots);
  }, [savedSnapshots]);

  useEffect(() => {
    persistScheduledNmapScans(scheduledScans);
    scheduledScansRef.current = scheduledScans;
  }, [scheduledScans]);

  useEffect(() => {
    loadingRef.current = loading;
  }, [loading]);

  const hasEnabledSchedules = useMemo(() => scheduledScans.some((s) => s.enabled), [scheduledScans]);

  useEffect(() => {
    if (!showScheduler && !hasEnabledSchedules) return;
    setSchedulerNowMs(Date.now());
    const tick = window.setInterval(() => {
      const now = Date.now();
      setSchedulerNowMs(now);
      if (loadingRef.current) return;
      const due = scheduledScansRef.current.find(
        (s) => s.enabled && s.lastRunStatus !== 'running' && now >= s.nextRunAt
      );
      if (due) {
        setScheduledScans((prev) =>
          prev.map((item) =>
            item.id === due.id
              ? {
                  ...item,
                  nextRunAt: now + item.intervalSeconds * 1000,
                  lastRunStatus: 'running',
                  lastRunError: undefined,
                }
              : item
          )
        );
        void executeNmapScanRef.current({
          target: due.target,
          config: due.scanConfig,
          scheduleId: due.id,
          scheduleLabel: due.label,
        });
      }
    }, 1000);
    return () => window.clearInterval(tick);
  }, [showScheduler, hasEnabledSchedules]);

  useEffect(() => {
    if (!showTemplateDropdown) return;
    const handleClickOutside = (event: MouseEvent) => {
      if (templateDropdownRef.current && !templateDropdownRef.current.contains(event.target as Node)) {
        setShowTemplateDropdown(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setShowTemplateDropdown(false);
    };
    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [showTemplateDropdown]);

  useEffect(() => {
    return () => {
      abortControllerRef.current?.abort();
      vulnAbortControllerRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (!loading) return;
    if (scanStartMsRef.current === null) {
      scanStartMsRef.current = Date.now();
    }
    const timer = window.setInterval(() => {
      if (scanStartMsRef.current !== null) {
        setElapsedMs(Date.now() - scanStartMsRef.current);
      }
    }, 200);
    return () => window.clearInterval(timer);
  }, [loading]);

  const allTemplates = useMemo(() => [...customTemplates, ...DEFAULT_SCAN_TEMPLATES], [customTemplates]);
  const activeTemplate = useMemo(
    () => allTemplates.find((t) => t.id === activeTemplateId) || null,
    [allTemplates, activeTemplateId]
  );

  const handleSelectTcpTechnique = (tech: TcpTechnique) => {
    setTcpTechnique(tech);
    setScanTypesSelected((prev) => {
      const withoutTechniques = prev.filter((id) => !['connect', 'syn', 'null', 'fin', 'xmas', 'ping'].includes(id));
      return [tech, ...withoutTechniques];
    });
  };

  const toggleScanOption = (id: string) => {
    setScanTypesSelected((prev) => {
      if (id === 'ping') {
        return prev.includes('ping') ? [tcpTechnique] : ['ping'];
      }
      const cleaned = prev.filter((x) => x !== 'ping');
      if (cleaned.includes(id)) {
        const next = cleaned.filter((x) => x !== id);
        return next.length > 0 ? next : [tcpTechnique];
      }
      return [...cleaned, id];
    });
  };

  const toggleNseScript = (scriptId: string) => {
    setNseScripts((prev) =>
      prev.includes(scriptId) ? prev.filter((s) => s !== scriptId) : [...prev, scriptId]
    );
  };

  const currentFlagsPreview = useMemo(
    () =>
      buildFlagsPreview({
        scanTypes: scanTypesSelected,
        portSpec,
        topPorts,
        customFlags,
        timingTemplate,
        minRate,
        maxRate,
        maxRetries,
        hostTimeout,
        versionIntensity,
        nseScripts,
        skipHostDiscovery,
        noDnsResolution,
        openOnly,
        showReason,
      }),
    [
      scanTypesSelected,
      portSpec,
      topPorts,
      customFlags,
      timingTemplate,
      minRate,
      maxRate,
      maxRetries,
      hostTimeout,
      versionIntensity,
      nseScripts,
      skipHostDiscovery,
      noDnsResolution,
      openOnly,
      showReason,
    ]
  );

  const currentConfigScheduleOption = useMemo<ScheduleProfileOption>(
    () => ({
      id: 'current',
      name: activeTemplate ? `Current (${activeTemplate.name})` : 'Current Scanner Configuration',
      flagsPreview: currentFlagsPreview,
      config: {
        scanTypes: [...scanTypesSelected],
        customFlags,
        portSpec,
        topPorts,
        timingTemplate,
        minRate,
        maxRate,
        maxRetries,
        hostTimeout,
        versionIntensity,
        nseScripts: [...nseScripts],
        skipHostDiscovery,
        noDnsResolution,
        openOnly,
        showReason,
      },
    }),
    [
      activeTemplate,
      currentFlagsPreview,
      scanTypesSelected,
      customFlags,
      portSpec,
      topPorts,
      timingTemplate,
      minRate,
      maxRate,
      maxRetries,
      hostTimeout,
      versionIntensity,
      nseScripts,
      skipHostDiscovery,
      noDnsResolution,
      openOnly,
      showReason,
    ]
  );

  const scheduleProfileOptions = useMemo<ScheduleProfileOption[]>(
    () =>
      allTemplates.map((tpl) => {
        const config: ScheduledNmapScanConfig = {
          scanTypes: [...tpl.scanTypes],
          customFlags: tpl.customFlags || '',
          portSpec: tpl.portSpec || '',
          topPorts: tpl.topPorts || '',
          timingTemplate: tpl.timingTemplate || '4',
          minRate: tpl.minRate || '',
          maxRate: tpl.maxRate || '',
          maxRetries: tpl.maxRetries ?? '1',
          hostTimeout: tpl.hostTimeout ?? '45',
          versionIntensity: tpl.versionIntensity ?? '6',
          nseScripts: tpl.nseScripts ? [...tpl.nseScripts] : [],
          skipHostDiscovery: Boolean(tpl.skipHostDiscovery),
          noDnsResolution: Boolean(tpl.noDnsResolution),
          openOnly: Boolean(tpl.openOnly),
          showReason: tpl.showReason ?? true,
        };
        return {
          id: tpl.id,
          name: tpl.name,
          flagsPreview: buildFlagsPreview(config),
          config,
        };
      }),
    [allTemplates]
  );

  const handleAddSchedule = (schedule: ScheduledNmapScan) => {
    setScheduledScans((prev) => [schedule, ...prev].slice(0, 20));
    showToast(`Scheduled "${schedule.label}" (${schedule.intervalLabel})`, 'success');
  };

  const handleToggleSchedule = (id: string) => {
    const now = Date.now();
    setScheduledScans((prev) =>
      prev.map((item) => {
        if (item.id !== id) return item;
        const nextEnabled = !item.enabled;
        return {
          ...item,
          enabled: nextEnabled,
          nextRunAt: nextEnabled ? now + item.intervalSeconds * 1000 : item.nextRunAt,
        };
      })
    );
  };

  const handleDeleteSchedule = (id: string) => {
    setScheduledScans((prev) => prev.filter((item) => item.id !== id));
    showToast('Removed scheduled scan', 'info');
  };

  const handleRunScheduleNow = (schedule: ScheduledNmapScan) => {
    if (loadingRef.current) return;
    const now = Date.now();
    setScheduledScans((prev) =>
      prev.map((item) =>
        item.id === schedule.id
          ? {
              ...item,
              nextRunAt: item.enabled ? now + item.intervalSeconds * 1000 : item.nextRunAt,
              lastRunStatus: 'running',
              lastRunError: undefined,
            }
          : item
      )
    );
    void executeNmapScanRef.current({
      target: schedule.target,
      config: schedule.scanConfig,
      scheduleId: schedule.id,
      scheduleLabel: schedule.label,
    });
  };

  const handleLoadTemplate = (tpl: NmapScanTemplate) => {
    const types = [...tpl.scanTypes];
    const detectedTech = (['connect', 'syn', 'null', 'fin', 'xmas'] as TcpTechnique[]).find((t) => types.includes(t)) || 'connect';
    setTcpTechnique(detectedTech);
    setScanTypesSelected(types);
    setPortSpec(tpl.portSpec || '');
    setTopPorts(tpl.topPorts || '');
    setCustomFlags(tpl.customFlags || '');
    setTimingTemplate(tpl.timingTemplate || '4');
    setMinRate(tpl.minRate || '');
    setMaxRate(tpl.maxRate || '');
    setMaxRetries(tpl.maxRetries ?? '1');
    setHostTimeout(tpl.hostTimeout ?? '45');
    setVersionIntensity(tpl.versionIntensity ?? '6');
    setNseScripts(tpl.nseScripts ? [...tpl.nseScripts] : []);
    setSkipHostDiscovery(Boolean(tpl.skipHostDiscovery));
    setNoDnsResolution(Boolean(tpl.noDnsResolution));
    setOpenOnly(Boolean(tpl.openOnly));
    setShowReason(tpl.showReason ?? true);
    setActiveTemplateId(tpl.id);
    setShowTemplateDropdown(false);
    setShowSaveTemplateForm(false);
    showToast(`Loaded scan profile: ${tpl.name}`, 'success');
  };

  const handleSaveTemplate = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedName = newTemplateName.trim();
    if (!trimmedName) {
      showToast('Please enter a profile name', 'error');
      return;
    }

    const existingIdx = customTemplates.findIndex((t) => t.name.toLowerCase() === trimmedName.toLowerCase());
    const newTpl: NmapScanTemplate = {
      id: existingIdx >= 0 ? customTemplates[existingIdx].id : `custom-${crypto.randomUUID()}`,
      name: trimmedName,
      description: newTemplateDesc.trim() || undefined,
      scanTypes: [...scanTypesSelected],
      portSpec: portSpec.trim(),
      topPorts: topPorts.trim(),
      customFlags: scanTypesSelected.includes('custom') ? customFlags.trim() : '',
      timingTemplate,
      minRate,
      maxRate,
      maxRetries,
      hostTimeout,
      versionIntensity,
      nseScripts: [...nseScripts],
      skipHostDiscovery,
      noDnsResolution,
      openOnly,
      showReason,
      isBuiltIn: false,
      createdAt: new Date().toISOString(),
    };

    if (existingIdx >= 0) {
      const updated = [...customTemplates];
      updated[existingIdx] = newTpl;
      setCustomTemplates(updated);
      showToast(`Updated profile "${trimmedName}"`, 'success');
    } else {
      setCustomTemplates([newTpl, ...customTemplates]);
      showToast(`Saved profile "${trimmedName}"`, 'success');
    }

    setActiveTemplateId(newTpl.id);
    setNewTemplateName('');
    setNewTemplateDesc('');
    setShowSaveTemplateForm(false);
  };

  const handleDeleteTemplate = (e: React.MouseEvent, id: string, name: string) => {
    e.stopPropagation();
    setCustomTemplates((prev) => prev.filter((t) => t.id !== id));
    if (activeTemplateId === id) setActiveTemplateId(null);
    showToast(`Deleted profile "${name}"`, 'info');
  };

  const handleResetScanDefaults = () => {
    setTcpTechnique('connect');
    setScanTypesSelected(['connect', 'version']);
    setPortSpec('');
    setTopPorts('30');
    setCustomFlags('');
    setTimingTemplate('4');
    setMinRate('');
    setMaxRate('');
    setMaxRetries('1');
    setHostTimeout('45');
    setVersionIntensity('6');
    setNseScripts(['default']);
    setSkipHostDiscovery(false);
    setNoDnsResolution(false);
    setOpenOnly(false);
    setShowReason(true);
    setActiveTemplateId(null);
    setShowTemplateDropdown(false);
    showToast('Reset Nmap configuration to defaults', 'info');
  };

  const handleCopyCommand = async () => {
    const cmd = `nmap ${currentFlagsPreview} ${target.trim()}`;
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedCmd(true);
      setTimeout(() => setCopiedCmd(false), 1800);
      showToast('Copied Nmap command to clipboard', 'success');
    } catch {
      showToast('Unable to copy to clipboard', 'error');
    }
  };

  const handleCancelScan = () => {
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
      abortControllerRef.current = null;
      setLoading(false);
      setScanProgress((prev) => ({
        ...prev,
        status: 'cancelled',
        message: `Scan cancelled by user at ${Math.round(prev.percent)}%`,
      }));
      showToast('Scan cancelled', 'info');
    }
  };

  const parsedResult = useMemo(() => (result ? parseNmapOutput(result.output) : null), [result]);

  const currentHost: NmapHostResult | null = useMemo(() => {
    if (!parsedResult) return null;
    if (typeof selectedHostIndex === 'number' && parsedResult.hosts[selectedHostIndex]) {
      return parsedResult.hosts[selectedHostIndex];
    }
    return parsedResult.hosts[0] || null;
  }, [selectedHostIndex, parsedResult]);

  const historySnapshots: SavedNmapSnapshot[] = useMemo(() => {
    return history
      .filter((item: any) => item?.result?.output && (!result || item.result.date !== result.date))
      .slice(0, 15)
      .map((item: any) => ({
        id: `history-${item.id}`,
        label: `History: ${item.target}`,
        target: item.target,
        date: item.result?.date || item.timestamp,
        output: item.result.output,
        command: item.result?.meta?.command,
      }));
  }, [history, result]);

  const selectedBaseline = useMemo(() => {
    if (!selectedBaselineId) return null;
    return (
      savedSnapshots.find((s) => s.id === selectedBaselineId) ||
      historySnapshots.find((s) => s.id === selectedBaselineId) ||
      null
    );
  }, [selectedBaselineId, savedSnapshots, historySnapshots]);

  const diffReport = useMemo(() => {
    if (!selectedBaseline || !result) return null;
    return compareNmapScans(selectedBaseline, result);
  }, [selectedBaseline, result]);

  const currentHostDiff = useMemo(() => {
    if (!diffReport || !currentHost) return null;
    const key = getHostComparisonKey(currentHost);
    return diffReport.hosts.find((h) => h.hostKey === key) || null;
  }, [diffReport, currentHost]);

  const currentHostPortDiffMap = useMemo(() => {
    const map = new Map<string, PortDiffChange>();
    if (!currentHostDiff) return map;
    for (const entry of currentHostDiff.addedPorts) {
      map.set(`${entry.port}/${entry.protocol.toLowerCase()}`, 'added');
    }
    for (const entry of currentHostDiff.changedPorts) {
      map.set(`${entry.port}/${entry.protocol.toLowerCase()}`, 'changed');
    }
    for (const entry of currentHostDiff.unchangedPorts) {
      map.set(`${entry.port}/${entry.protocol.toLowerCase()}`, 'unchanged');
    }
    return map;
  }, [currentHostDiff]);

  const handleOpenSaveBaseline = () => {
    if (!result) return;
    const shortTime = new Date(result.date).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    setBaselineLabelInput(`${result.target} (${shortTime})`);
    setShowSaveBaselineForm(true);
  };

  const handleSaveBaselineSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!result) return;
    const cleanLabel = baselineLabelInput.trim() || `${result.target} Baseline`;
    const newSnapshot: SavedNmapSnapshot = {
      id: `snap-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      label: cleanLabel,
      target: result.target,
      date: result.date,
      output: result.output,
      command: result.meta?.command,
    };
    setSavedSnapshots((prev) => [newSnapshot, ...prev].slice(0, 25));
    setShowSaveBaselineForm(false);
    setBaselineLabelInput('');
    showToast(`Saved baseline "${cleanLabel}" for future comparisons`, 'success');
  };

  const handleDeleteSnapshot = (id: string) => {
    const existing = savedSnapshots.find((s) => s.id === id);
    setSavedSnapshots((prev) => prev.filter((s) => s.id !== id));
    if (selectedBaselineId === id) {
      setSelectedBaselineId(null);
    }
    if (existing) {
      showToast(`Deleted baseline "${existing.label}"`, 'info');
    }
  };

  const openTargetsForVulnAudit: VulnAuditTargetPort[] = useMemo(() => {
    if (!parsedResult) return [];
    if (typeof selectedHostIndex === 'number' && parsedResult.hosts[selectedHostIndex]) {
      return extractOpenTargetsFromHosts([parsedResult.hosts[selectedHostIndex]]);
    }
    return extractOpenTargetsFromHosts(parsedResult.hosts);
  }, [parsedResult, selectedHostIndex]);

  const currentHostVulnByPort = useMemo(() => {
    const map = new Map<string, { count: number; highestSeverity: VulnSeverity | 'none' }>();
    if (!vulnAuditReport || !currentHost) return map;
    const hostCandidates = new Set(
      [currentHost.ip, currentHost.hostname, currentHost.host.replace(/\s*\([^)]*\)\s*$/, '')]
        .filter(Boolean)
        .map((s) => String(s).trim().toLowerCase())
    );
    for (const ap of vulnAuditReport.auditedPorts) {
      const matchesHost =
        hostCandidates.has(ap.host.trim().toLowerCase()) ||
        (ap.ip ? hostCandidates.has(ap.ip.trim().toLowerCase()) : false);
      if (matchesHost) {
        map.set(`${ap.port}/${ap.protocol.toLowerCase()}`, {
          count: ap.findingsCount,
          highestSeverity: ap.highestSeverity,
        });
      }
    }
    return map;
  }, [vulnAuditReport, currentHost]);

  const handleCancelVulnAudit = () => {
    if (vulnAbortControllerRef.current) {
      vulnAbortControllerRef.current.abort();
      vulnAbortControllerRef.current = null;
      setVulnAuditProgress((prev) => ({
        ...prev,
        status: 'cancelled',
        message: 'Follow-up vulnerability audit cancelled.',
      }));
      showToast('Vulnerability audit cancelled', 'info');
    }
  };

  const runVulnAudit = async (
    targetsOverride?: VulnAuditTargetPort[],
    options?: { switchToTab?: boolean }
  ) => {
    const targets = targetsOverride ?? openTargetsForVulnAudit;
    if (targets.length === 0) {
      showToast('No open ports discovered to audit.', 'info');
      return;
    }

    vulnAbortControllerRef.current?.abort();
    const controller = new AbortController();
    vulnAbortControllerRef.current = controller;

    if (options?.switchToTab) {
      setViewMode('vuln');
    }
    setVulnAuditError('');
    setVulnAuditReport(null);
    setVulnAuditPortFilter(null);
    setVulnAuditProgress({
      status: 'running',
      percent: 5,
      completedPorts: 0,
      totalPorts: targets.length,
      findingsSoFar: 0,
      message: `Launching passive vulnerability audit on ${targets.length} open ${targets.length === 1 ? 'port' : 'ports'}...`,
    });

    try {
      const response = await fetch(getApiUrl('/api/nmap/vuln-audit'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targets }),
        signal: controller.signal,
      });

      if (!response.ok) {
        let errMsg = 'Vulnerability detection scan failed.';
        try {
          const errData = await response.json();
          if (errData?.error) errMsg = errData.error;
        } catch {
          // ignore
        }
        throw new Error(errMsg);
      }

      const reader = response.body?.getReader();
      if (!reader) throw new Error('Unable to read vulnerability audit response stream.');

      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() || '';

        for (const line of lines) {
          if (!line.trim()) continue;
          let data: any;
          try {
            data = JSON.parse(line);
          } catch {
            continue;
          }

          if (data.type === 'progress') {
            setVulnAuditProgress((prev) => ({
              status: 'running',
              percent: typeof data.percent === 'number' ? Math.max(prev.percent, Math.min(100, data.percent)) : prev.percent,
              completedPorts: typeof data.completedPorts === 'number' ? data.completedPorts : prev.completedPorts,
              totalPorts: typeof data.totalPorts === 'number' ? data.totalPorts : prev.totalPorts,
              findingsSoFar: typeof data.findingsSoFar === 'number' ? data.findingsSoFar : prev.findingsSoFar,
              currentTarget: data.currentTarget ?? prev.currentTarget,
              message: typeof data.message === 'string' ? data.message : prev.message,
            }));
          } else if (data.type === 'result' && data.report) {
            const report = data.report as NmapVulnAuditReport;
            setVulnAuditReport(report);
            setVulnAuditProgress({
              status: 'complete',
              percent: 100,
              completedPorts: report.portsAudited,
              totalPorts: report.portsAudited,
              findingsSoFar: report.summary.total,
              message: 'Vulnerability audit complete',
            });
            showToast(
              `Vulnerability audit finished: ${report.summary.total} finding${report.summary.total === 1 ? '' : 's'} across ${report.portsAudited} open port${report.portsAudited === 1 ? '' : 's'}`,
              report.summary.critical > 0 || report.summary.high > 0 ? 'info' : 'success'
            );
          } else if (data.type === 'error') {
            throw new Error(data.error || 'Vulnerability audit error');
          }
        }
      }
    } catch (err: any) {
      if (err?.name === 'AbortError') return;
      setVulnAuditProgress(INITIAL_VULN_PROGRESS);
      setVulnAuditError(err?.message || 'An unexpected error occurred during the vulnerability audit.');
    } finally {
      if (vulnAbortControllerRef.current === controller) {
        vulnAbortControllerRef.current = null;
      }
    }
  };

  const executeNmapScan = async (override?: {
    target: string;
    config: ScheduledNmapScanConfig;
    scheduleId?: string;
    scheduleLabel?: string;
  }) => {
    const activeTarget = (override ? override.target : target).trim();
    const cfg: ScheduledNmapScanConfig = override
      ? override.config
      : {
          scanTypes: scanTypesSelected,
          customFlags,
          portSpec,
          topPorts,
          timingTemplate,
          minRate,
          maxRate,
          maxRetries,
          hostTimeout,
          versionIntensity,
          nseScripts,
          skipHostDiscovery,
          noDnsResolution,
          openOnly,
          showReason,
        };

    if (!isValidTarget(activeTarget)) {
      const msg = 'Invalid target. Enter a valid IPv4 address, hostname, comma-separated list, or CIDR block (e.g. 192.168.1.0/28).';
      setError(msg);
      if (override?.scheduleId) {
        setScheduledScans((prev) =>
          prev.map((s) =>
            s.id === override.scheduleId
              ? { ...s, lastRunStatus: 'error', lastRunError: msg, lastRunAt: new Date().toISOString() }
              : s
          )
        );
      }
      return;
    }

    const portError = validateClientPortSpec(cfg.portSpec);
    if (portError) {
      setError(portError);
      if (override?.scheduleId) {
        setScheduledScans((prev) =>
          prev.map((s) =>
            s.id === override.scheduleId
              ? { ...s, lastRunStatus: 'error', lastRunError: portError, lastRunAt: new Date().toISOString() }
              : s
          )
        );
      }
      return;
    }

    if (cfg.minRate && cfg.maxRate && parseInt(cfg.minRate, 10) > parseInt(cfg.maxRate, 10)) {
      setError('Min Scan Rate cannot exceed Max Scan Rate.');
      return;
    }

    if (override) {
      setTarget(activeTarget);
    }

    abortControllerRef.current?.abort();
    vulnAbortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;

    scanStartMsRef.current = Date.now();
    setElapsedMs(0);
    setLoading(true);
    setScanProgress({
      ...INITIAL_PROGRESS_STATE,
      status: 'running',
      percent: 2,
      phase: 'init',
      message: override?.scheduleLabel
        ? `Running scheduled scan: ${override.scheduleLabel}...`
        : 'Initializing scan request...',
    });
    setError('');
    setResult(null);
    setVulnAuditReport(null);
    setVulnAuditProgress(INITIAL_VULN_PROGRESS);
    setVulnAuditError('');
    setVulnAuditPortFilter(null);
    setViewMode('parsed');
    setShowSaveBaselineForm(false);
    setSelectedHostIndex('all');
    setPortSearchTerm('');
    setPortStateFilter('all');

    try {
      const flagsToSend = cfg.scanTypes.includes('custom') ? cfg.customFlags : '';
      const response = await fetch(getApiUrl('/api/nmap'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          target: activeTarget,
          scanType: cfg.scanTypes,
          portSpec: cfg.portSpec.trim() || undefined,
          topPorts: !cfg.portSpec.trim() && cfg.topPorts.trim() ? parseInt(cfg.topPorts.trim(), 10) : undefined,
          customFlags: flagsToSend,
          maxRate: cfg.maxRate || undefined,
          minRate: cfg.minRate || undefined,
          timingTemplate: cfg.timingTemplate,
          maxRetries: cfg.maxRetries !== '' ? parseInt(cfg.maxRetries, 10) : undefined,
          hostTimeout: cfg.hostTimeout ? parseInt(cfg.hostTimeout, 10) : undefined,
          versionIntensity: cfg.versionIntensity ? parseInt(cfg.versionIntensity, 10) : 6,
          nseScripts: cfg.nseScripts,
          skipHostDiscovery: cfg.skipHostDiscovery,
          noDnsResolution: cfg.noDnsResolution,
          openOnly: cfg.openOnly,
          showReason: cfg.showReason,
        }),
      });

      if (!response.ok) {
        const errData = await response.json().catch(() => ({}));
        throw new Error(errData.error || `Server error: ${response.status}`);
      }

      const reader = response.body?.getReader();
      if (!reader) throw new Error('Streaming response not supported by browser.');

      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() || '';

        for (const line of lines) {
          if (!line.trim()) continue;
          let data: any;
          try {
            data = JSON.parse(line);
          } catch {
            continue;
          }

          if (data.type === 'progress') {
            const elapsedSecStr = scanStartMsRef.current
              ? ((Date.now() - scanStartMsRef.current) / 1000).toFixed(1)
              : '0.0';
            setScanProgress((prev) => {
              const nextDiscoveries =
                data.discoveredPort &&
                !prev.liveDiscoveries.some(
                  (d) => d.host === data.discoveredPort.host && d.port === data.discoveredPort.port
                )
                  ? [
                      ...prev.liveDiscoveries,
                      {
                        host: data.discoveredPort.host,
                        port: data.discoveredPort.port,
                        service: data.discoveredPort.service,
                        foundAtSec: elapsedSecStr,
                      },
                    ].slice(-12)
                  : prev.liveDiscoveries;

              return {
                ...prev,
                status: 'running',
                percent: typeof data.percent === 'number' ? Math.max(prev.percent, Math.min(100, data.percent)) : prev.percent,
                phase: (data.phase as ScanPhase) || prev.phase,
                message: typeof data.message === 'string' ? data.message : prev.message,
                currentHost: data.currentHost ?? prev.currentHost,
                hostIndex: typeof data.hostIndex === 'number' ? data.hostIndex : prev.hostIndex,
                hostsTotal: typeof data.hostsTotal === 'number' ? data.hostsTotal : prev.hostsTotal,
                portsProbed: typeof data.portsProbed === 'number' ? data.portsProbed : prev.portsProbed,
                portsTotal: typeof data.portsTotal === 'number' ? data.portsTotal : prev.portsTotal,
                openFound: typeof data.openFound === 'number' ? data.openFound : prev.openFound,
                filteredFound: typeof data.filteredFound === 'number' ? data.filteredFound : prev.filteredFound,
                closedFound: typeof data.closedFound === 'number' ? data.closedFound : prev.closedFound,
                liveDiscoveries: nextDiscoveries,
              };
            });
          } else if (data.type === 'result') {
            if (scanStartMsRef.current !== null) {
              setElapsedMs(Date.now() - scanStartMsRef.current);
            }
            setScanProgress((prev) => ({
              ...prev,
              status: 'complete',
              percent: 100,
              phase: 'complete',
              message: 'Scan complete',
            }));
            const completedIso = new Date().toISOString();
            const finalResult = {
              target: data.target,
              output: data.output,
              meta: data.meta as NmapScanMeta | undefined,
              date: completedIso,
            };
            setResult(finalResult);
            addToHistory(data.target, finalResult);
            // Automatically select the most recent saved baseline matching this target if none is active
            setSelectedBaselineId((prevSelected) => {
              if (prevSelected) return prevSelected;
              const matching = savedSnapshots.find(
                (s) => s.target.trim().toLowerCase() === String(data.target || '').trim().toLowerCase()
              );
              return matching ? matching.id : null;
            });

            if (override?.scheduleId) {
              const parsedForSchedule = parseNmapOutput(finalResult.output);
              const openCount =
                typeof finalResult.meta?.openPortsTotal === 'number'
                  ? finalResult.meta.openPortsTotal
                  : parsedForSchedule.hosts.reduce(
                      (sum, h) => sum + h.ports.filter((p) => p.state === 'open').length,
                      0
                    );
              setScheduledScans((prev) =>
                prev.map((s) =>
                  s.id === override.scheduleId
                    ? {
                        ...s,
                        lastRunAt: completedIso,
                        lastRunStatus: 'success',
                        lastRunOpenPorts: openCount,
                        lastRunError: undefined,
                        runCount: s.runCount + 1,
                      }
                    : s
                )
              );
              showToast(`Scheduled scan "${override.scheduleLabel || activeTarget}" completed!`, 'success');
            } else {
              showToast('Nmap scan completed successfully!', 'success');
            }

            if (autoRunVulnAudit) {
              const parsedForFollowup = parseNmapOutput(finalResult.output);
              const discoveredOpen = extractOpenTargetsFromHosts(parsedForFollowup.hosts);
              if (discoveredOpen.length > 0) {
                void runVulnAudit(discoveredOpen, { switchToTab: true });
              }
            }
          } else if (data.type === 'error') {
            throw new Error(data.error);
          }
        }
      }
    } catch (err: any) {
      if (err?.name === 'AbortError') {
        if (override?.scheduleId) {
          setScheduledScans((prev) =>
            prev.map((s) =>
              s.id === override.scheduleId
                ? { ...s, lastRunStatus: undefined }
                : s
            )
          );
        }
        return;
      }
      const errMsg = err?.message || 'An unexpected error occurred during the scan.';
      setScanProgress((prev) => ({ ...prev, status: 'idle' }));
      setError(errMsg);
      if (override?.scheduleId) {
        setScheduledScans((prev) =>
          prev.map((s) =>
            s.id === override.scheduleId
              ? {
                  ...s,
                  lastRunAt: new Date().toISOString(),
                  lastRunStatus: 'error',
                  lastRunError: errMsg,
                }
              : s
          )
        );
      }
    } finally {
      if (abortControllerRef.current === controller) {
        abortControllerRef.current = null;
      }
      setLoading(false);
    }
  };

  executeNmapScanRef.current = executeNmapScan;

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    await executeNmapScan();
  };

  const loadHistoryItem = (item: any) => {
    vulnAbortControllerRef.current?.abort();
    setResult(item.result);
    setTarget(item.target);
    setShowHistory(false);
    setVulnAuditReport(null);
    setVulnAuditProgress(INITIAL_VULN_PROGRESS);
    setVulnAuditError('');
    setVulnAuditPortFilter(null);
    setViewMode('parsed');
    setShowSaveBaselineForm(false);
    setSelectedHostIndex('all');
    setPortSearchTerm('');
    setPortStateFilter('all');
  };

  const exportAllToCsv = () => {
    if (!parsedResult) return;
    const rows: Record<string, string | number>[] = [];
    parsedResult.hosts.forEach((h) => {
      if (h.ports.length === 0) {
        rows.push({
          Host: h.host,
          IP: h.ip || '-',
          Status: h.status,
          Latency: h.latency || '-',
          Port: 'None',
          Protocol: '-',
          State: h.status === 'down' ? 'host down' : 'no open ports',
          Reason: h.statusReason || '-',
          Service: '-',
          Version: '-',
          Scripts: '-',
        });
      } else {
        h.ports.forEach((p) => {
          rows.push({
            Host: h.host,
            IP: h.ip || '-',
            Status: h.status,
            Latency: h.latency || '-',
            Port: p.port,
            Protocol: p.protocol,
            State: p.state,
            Reason: p.reason || '-',
            Service: p.service,
            Version: p.version || '-',
            Scripts: p.scripts?.map((s) => `${s.name}: ${s.output.join(' | ')}`).join('; ') || '-',
          });
        });
      }
    });
    downloadCsv(rows, `nmap-scan-${target.replace(/[^a-zA-Z0-9]/g, '_')}`);
  };

  const exportRawTxt = () => {
    if (!result) return;
    const blob = new Blob([result.output], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `nmap-scan-${result.target.replace(/[^a-zA-Z0-9]/g, '_')}.nmap.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const filteredNmapHosts = useMemo(() => {
    if (!parsedResult) return [];
    const q = hostSearchTerm.trim().toLowerCase();
    return parsedResult.hosts.filter((h) => {
      const matchesSearch =
        !q ||
        h.host.toLowerCase().includes(q) ||
        (h.ip || '').toLowerCase().includes(q) ||
        (h.os || '').toLowerCase().includes(q);
      const hasOpen = h.ports.some((p) => p.state === 'open');
      return matchesSearch && (filterActiveOnly ? hasOpen : true);
    });
  }, [parsedResult, hostSearchTerm, filterActiveOnly]);

  const filteredHostPorts = useMemo(() => {
    if (!currentHost) return [];
    const q = portSearchTerm.trim().toLowerCase();
    return currentHost.ports.filter((p) => {
      const matchesState = portStateFilter === 'all' || p.state === portStateFilter;
      const matchesSearch =
        !q ||
        String(p.port).includes(q) ||
        p.service.toLowerCase().includes(q) ||
        (p.version || '').toLowerCase().includes(q) ||
        (p.reason || '').toLowerCase().includes(q) ||
        (p.scripts || []).some(
          (s) => s.name.toLowerCase().includes(q) || s.output.some((l) => l.toLowerCase().includes(q))
        );
      return matchesState && matchesSearch;
    });
  }, [currentHost, portSearchTerm, portStateFilter]);

  const totalOpenPortsAcrossNmap = useMemo(() => {
    if (!parsedResult) return 0;
    return parsedResult.hosts.reduce((acc, h) => acc + h.ports.filter((p) => p.state === 'open').length, 0);
  }, [parsedResult]);

  const isPingMode = scanTypesSelected.includes('ping');

  return (
    <div className="space-y-6">
      <ReconScannerBar activeTool="nmap" target={target} onPivotTool={onPivotTool} />
      {/* Scanner Configuration Card */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-5">
        {/* Top Header */}
        <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3">
          <div>
            <h3 className="text-lg font-semibold text-zinc-900 dark:text-zinc-100">Nmap Scanner</h3>
            <p className="text-xs text-zinc-500 mt-0.5">
              High-accuracy TCP/TLS service discovery, banner &amp; certificate probing, and multi-target CIDR auditing
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {/* Template Manager Dropdown */}
            <div className="relative" ref={templateDropdownRef}>
              <button
                type="button"
                data-testid="nmap-template-btn"
                onClick={() => {
                  setShowTemplateDropdown((prev) => !prev);
                  setShowSaveTemplateForm(false);
                }}
                className={clsx(
                  'transition-colors flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border font-medium whitespace-nowrap shrink-0',
                  showTemplateDropdown || activeTemplate
                    ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/30'
                    : 'text-zinc-600 hover:text-emerald-600 dark:text-zinc-300 dark:hover:text-emerald-400 bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800'
                )}
                aria-expanded={showTemplateDropdown}
                aria-haspopup="true"
              >
                <Bookmark size={14} />
                <span className="max-w-[160px] truncate">{activeTemplate ? activeTemplate.name : 'Scan Profiles'}</span>
                <ChevronDown size={13} className={clsx('transition-transform', showTemplateDropdown && 'rotate-180')} />
              </button>

              {showTemplateDropdown && (
                <div className="absolute right-0 mt-2 w-80 sm:w-96 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl shadow-xl z-30 overflow-hidden">
                  <div className="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/70 flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Sliders size={14} className="text-emerald-500" />
                      <span className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">
                        Scan Profiles ({allTemplates.length})
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={handleResetScanDefaults}
                        className="text-[11px] text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200 px-2 py-1 rounded-md hover:bg-zinc-200/60 dark:hover:bg-zinc-800 transition-colors flex items-center gap-1"
                      >
                        <RotateCcw size={11} /> Reset
                      </button>
                      <button
                        type="button"
                        onClick={() => setShowSaveTemplateForm((prev) => !prev)}
                        className={clsx(
                          'text-[11px] font-medium px-2.5 py-1 rounded-lg transition-colors flex items-center gap-1',
                          showSaveTemplateForm
                            ? 'bg-zinc-200 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-200'
                            : 'bg-emerald-500 hover:bg-emerald-600 text-white dark:text-zinc-950'
                        )}
                      >
                        <Plus size={12} />
                        {showSaveTemplateForm ? 'Cancel' : 'Save Current'}
                      </button>
                    </div>
                  </div>

                  {showSaveTemplateForm && (
                    <form
                      onSubmit={handleSaveTemplate}
                      className="p-3.5 border-b border-zinc-200 dark:border-zinc-800 bg-emerald-500/5 space-y-2.5"
                    >
                      <div className="text-[11px] font-mono px-2.5 py-1.5 rounded-lg bg-white dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-emerald-600 dark:text-emerald-400 truncate">
                        nmap {currentFlagsPreview}
                      </div>
                      <input
                        type="text"
                        value={newTemplateName}
                        onChange={(e) => setNewTemplateName(e.target.value)}
                        placeholder="Profile name (e.g., Internal Web Audit)"
                        maxLength={50}
                        autoFocus
                        className="w-full bg-white dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-1.5 text-xs focus:outline-none focus:border-emerald-500"
                      />
                      <input
                        type="text"
                        value={newTemplateDesc}
                        onChange={(e) => setNewTemplateDesc(e.target.value)}
                        placeholder="Short description (optional)"
                        maxLength={100}
                        className="w-full bg-white dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-1.5 text-xs focus:outline-none focus:border-emerald-500"
                      />
                      <div className="flex justify-end">
                        <button
                          type="submit"
                          className="bg-emerald-500 hover:bg-emerald-600 text-white dark:text-zinc-950 text-xs font-medium px-3 py-1.5 rounded-lg transition-colors"
                        >
                          Save Profile
                        </button>
                      </div>
                    </form>
                  )}

                  <div className="max-h-80 overflow-y-auto divide-y divide-zinc-100 dark:divide-zinc-800/70">
                    {customTemplates.length > 0 && (
                      <div className="p-2">
                        <div className="px-2 py-1 text-[11px] font-semibold text-zinc-500">
                          Custom Profiles ({customTemplates.length})
                        </div>
                        <div className="space-y-1 mt-1">
                          {customTemplates.map((tpl) => {
                            const tplFlags = buildFlagsPreview({
                              scanTypes: tpl.scanTypes,
                              portSpec: tpl.portSpec || '',
                              topPorts: tpl.topPorts || '',
                              customFlags: tpl.customFlags || '',
                              timingTemplate: tpl.timingTemplate || '4',
                              minRate: tpl.minRate || '',
                              maxRate: tpl.maxRate || '',
                              maxRetries: tpl.maxRetries ?? '1',
                              hostTimeout: tpl.hostTimeout ?? '45',
                              versionIntensity: tpl.versionIntensity ?? '6',
                              nseScripts: tpl.nseScripts || [],
                              skipHostDiscovery: Boolean(tpl.skipHostDiscovery),
                              noDnsResolution: Boolean(tpl.noDnsResolution),
                              openOnly: Boolean(tpl.openOnly),
                              showReason: tpl.showReason ?? true,
                            });
                            return (
                              <div
                                key={tpl.id}
                                data-testid={`nmap-profile-option-${tpl.id}`}
                                role="button"
                                tabIndex={0}
                                onClick={() => handleLoadTemplate(tpl)}
                                onKeyDown={(e) => {
                                  if (e.key === 'Enter' || e.key === ' ') {
                                    e.preventDefault();
                                    handleLoadTemplate(tpl);
                                  }
                                }}
                                className="w-full text-left p-2.5 rounded-xl hover:bg-zinc-50 dark:hover:bg-zinc-800/60 transition-colors cursor-pointer group flex items-start justify-between gap-2"
                              >
                                <div className="min-w-0 flex-1">
                                  <div className="text-xs font-medium text-zinc-900 dark:text-zinc-100 truncate">
                                    {tpl.name}
                                  </div>
                                  {tpl.description && (
                                    <p className="text-[11px] text-zinc-500 truncate mt-0.5">{tpl.description}</p>
                                  )}
                                  <div className="text-[10px] font-mono text-emerald-600 dark:text-emerald-400 truncate mt-1">
                                    {tplFlags}
                                  </div>
                                </div>
                                <button
                                  type="button"
                                  onClick={(e) => handleDeleteTemplate(e, tpl.id, tpl.name)}
                                  className="p-1 text-zinc-400 hover:text-red-500 rounded-md hover:bg-red-500/10 transition-colors shrink-0"
                                  title={`Delete "${tpl.name}"`}
                                >
                                  <Trash2 size={13} />
                                </button>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}

                    <div className="p-2">
                      <div className="px-2 py-1 text-[11px] font-semibold text-zinc-500">Standard &amp; Audit Profiles</div>
                      <div className="space-y-1 mt-1">
                        {DEFAULT_SCAN_TEMPLATES.map((tpl) => {
                          const tplFlags = buildFlagsPreview({
                            scanTypes: tpl.scanTypes,
                            portSpec: tpl.portSpec || '',
                            topPorts: tpl.topPorts || '',
                            customFlags: tpl.customFlags || '',
                            timingTemplate: tpl.timingTemplate || '4',
                            minRate: tpl.minRate || '',
                            maxRate: tpl.maxRate || '',
                            maxRetries: tpl.maxRetries ?? '1',
                            hostTimeout: tpl.hostTimeout ?? '45',
                            versionIntensity: tpl.versionIntensity ?? '6',
                            nseScripts: tpl.nseScripts || [],
                            skipHostDiscovery: Boolean(tpl.skipHostDiscovery),
                            noDnsResolution: Boolean(tpl.noDnsResolution),
                            openOnly: Boolean(tpl.openOnly),
                            showReason: tpl.showReason ?? true,
                          });
                          return (
                            <button
                              key={tpl.id}
                              type="button"
                              data-testid={`nmap-profile-option-${tpl.id}`}
                              onClick={() => handleLoadTemplate(tpl)}
                              className={clsx(
                                'w-full text-left p-2.5 rounded-xl transition-colors flex items-start justify-between gap-2',
                                activeTemplateId === tpl.id
                                  ? 'bg-emerald-500/10 border border-emerald-500/30'
                                  : 'hover:bg-zinc-50 dark:hover:bg-zinc-800/60 border border-transparent'
                              )}
                            >
                              <div className="min-w-0 flex-1">
                                <div className="flex items-center gap-1.5">
                                  <span className="text-xs font-medium text-zinc-900 dark:text-zinc-100 truncate">
                                    {tpl.name}
                                  </span>
                                  {activeTemplateId === tpl.id && <Check size={12} className="text-emerald-500 shrink-0" />}
                                </div>
                                {tpl.description && (
                                  <p className="text-[11px] text-zinc-500 truncate mt-0.5">{tpl.description}</p>
                                )}
                                <div className="text-[10px] font-mono text-emerald-600 dark:text-emerald-400 truncate mt-1">
                                  {tplFlags}
                                </div>
                              </div>
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>

            <button
              type="button"
              data-testid="nmap-scheduler-btn"
              onClick={() => setShowScheduler((prev) => !prev)}
              className={clsx(
                'transition-colors flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border font-medium whitespace-nowrap shrink-0',
                showScheduler || scheduledScans.some((s) => s.enabled)
                  ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/30'
                  : 'text-zinc-600 hover:text-emerald-600 dark:text-zinc-300 dark:hover:text-emerald-400 bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800'
              )}
              aria-expanded={showScheduler}
            >
              <CalendarClock size={14} />
              <span>Schedules</span>
              {scheduledScans.filter((s) => s.enabled).length > 0 && (
                <span className="px-1.5 py-0.5 text-[10px] font-mono font-semibold tabular-nums rounded bg-emerald-500/20 text-emerald-700 dark:text-emerald-300">
                  {scheduledScans.filter((s) => s.enabled).length}
                </span>
              )}
            </button>

            <button
              type="button"
              onClick={() => setShowHistory(!showHistory)}
              className="text-zinc-500 hover:text-emerald-600 dark:text-zinc-400 dark:hover:text-emerald-400 transition-colors flex items-center gap-1.5 text-xs px-3 py-1.5 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg whitespace-nowrap shrink-0"
            >
              <History size={14} />
              {showHistory ? 'Hide History' : 'History'}
            </button>
          </div>
        </div>

        {/* Recurring Scan Scheduler Panel */}
        {showScheduler && (
          <NmapScanSchedulerPanel
            defaultTarget={target}
            currentConfigOption={currentConfigScheduleOption}
            profileOptions={scheduleProfileOptions}
            schedules={scheduledScans}
            nowMs={schedulerNowMs}
            scanLoading={loading}
            onAddSchedule={handleAddSchedule}
            onToggleSchedule={handleToggleSchedule}
            onDeleteSchedule={handleDeleteSchedule}
            onRunNow={handleRunScheduleNow}
          />
        )}

        {/* History Panel */}
        {showHistory && (
          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
            <div className="flex justify-between items-center mb-3">
              <h4 className="text-xs font-semibold text-zinc-700 dark:text-zinc-300">Recent Nmap Scans</h4>
              <button type="button" onClick={clearHistory} className="text-xs text-red-600 dark:text-red-400 hover:underline">
                Clear All
              </button>
            </div>
            {history.length === 0 ? (
              <p className="text-xs text-zinc-500">No scan history yet.</p>
            ) : (
              <div className="space-y-1.5 max-h-56 overflow-y-auto">
                {history.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => loadHistoryItem(item)}
                    className="w-full text-left flex justify-between items-center p-2 hover:bg-white dark:hover:bg-zinc-900 rounded-lg transition-colors group"
                  >
                    <div className="min-w-0">
                      <div className="text-xs text-emerald-600 dark:text-emerald-400 font-medium font-mono truncate">
                        {item.target}
                      </div>
                      <div className="text-[11px] text-zinc-500 font-mono tabular-nums">
                        {new Date(item.date).toLocaleString()}
                      </div>
                    </div>
                    <span className="text-xs text-zinc-400 group-hover:text-emerald-500 shrink-0 ml-2">Load</span>
                  </button>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Main Scan Form */}
        <form onSubmit={handleScan} className="space-y-5">
          {/* Target Input + Run / Cancel */}
          <div className="flex flex-col sm:flex-row gap-3">
            <div className="flex-1">
              <input
                type="text"
                data-testid="nmap-target-input"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="e.g. scanme.nmap.org, 1.1.1.1 or 192.168.1.0/29"
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors font-mono"
                required
              />
            </div>
            {loading ? (
              <button
                type="button"
                data-testid="nmap-cancel-btn"
                onClick={handleCancelScan}
                className="bg-red-600 hover:bg-red-500 text-white font-medium px-6 py-3 rounded-xl transition-colors flex items-center justify-center gap-2 whitespace-nowrap shrink-0"
              >
                <Square size={15} />
                Cancel Scan
              </button>
            ) : (
              <button
                type="submit"
                data-testid="nmap-run-btn"
                disabled={scanTypesSelected.length === 0}
                className="bg-emerald-500 hover:bg-emerald-600 text-white dark:text-zinc-950 font-medium px-6 py-3 rounded-xl transition-colors flex items-center justify-center gap-2 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <Terminal size={17} />
                Run Nmap
              </button>
            )}
          </div>

          {/* Target Quick Presets & Copyable Live Command Preview */}
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <span className="text-zinc-500 mr-1">Targets:</span>
              <button
                type="button"
                onClick={() => setTarget('scanme.nmap.org')}
                className="bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 px-2.5 py-1 rounded-lg transition-colors font-mono whitespace-nowrap"
              >
                scanme.nmap.org
              </button>
              <button
                type="button"
                onClick={() => setTarget('1.1.1.1, scanme.nmap.org')}
                className="bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 px-2.5 py-1 rounded-lg transition-colors font-mono whitespace-nowrap"
              >
                Multi-Host
              </button>
              <button
                type="button"
                onClick={() => setTarget('192.168.1.0/29')}
                className="bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 px-2.5 py-1 rounded-lg transition-colors font-mono whitespace-nowrap"
              >
                CIDR (/29)
              </button>
            </div>

            <div className="flex items-center gap-1.5 max-w-full lg:max-w-[60%]">
              <div
                data-testid="nmap-command-preview"
                className="text-[11px] font-mono text-zinc-600 dark:text-zinc-400 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 px-3 py-1.5 rounded-lg truncate flex-1"
                title={`nmap ${currentFlagsPreview} ${target}`}
              >
                <span className="text-emerald-600 dark:text-emerald-400 font-semibold">nmap</span> {currentFlagsPreview}{' '}
                <span className="text-zinc-800 dark:text-zinc-200">{target}</span>
              </div>
              <button
                type="button"
                onClick={handleCopyCommand}
                className="p-1.5 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 hover:border-emerald-500/50 text-zinc-500 hover:text-emerald-500 rounded-lg transition-colors shrink-0"
                title="Copy full Nmap command"
              >
                {copiedCmd ? <Check size={14} className="text-emerald-500" /> : <Copy size={14} />}
              </button>
            </div>
          </div>

          {/* Scan Technique & Discovery Options Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 pt-2 border-t border-zinc-200/80 dark:border-zinc-800/80">
            {/* Left: TCP Probe Mode + Detection Toggles */}
            <div className="lg:col-span-6 space-y-3">
              <div className="space-y-1.5">
                <span className="block text-xs font-medium text-zinc-500">TCP Probe Technique</span>
                <div className="flex flex-wrap gap-1 p-1 bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl">
                  {(
                    [
                      { id: 'connect', label: 'TCP Connect (-sT)' },
                      { id: 'syn', label: 'SYN (-sS)' },
                      { id: 'null', label: 'Null (-sN)' },
                      { id: 'fin', label: 'FIN (-sF)' },
                      { id: 'xmas', label: 'Xmas (-sX)' },
                    ] as const
                  ).map((tech) => {
                    const active = !isPingMode && tcpTechnique === tech.id;
                    return (
                      <button
                        key={tech.id}
                        type="button"
                        data-testid={`nmap-tech-${tech.id}`}
                        onClick={() => handleSelectTcpTechnique(tech.id)}
                        className={clsx(
                          'px-2.5 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0',
                          active
                            ? 'bg-white dark:bg-zinc-800 text-emerald-600 dark:text-emerald-400 shadow-xs'
                            : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
                        )}
                      >
                        {tech.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="flex flex-wrap gap-x-4 gap-y-2 text-xs text-zinc-700 dark:text-zinc-300 pt-1">
                {[
                  { id: 'version', label: 'Version & Banner (-sV)' },
                  { id: 'os', label: 'OS & Stack Hint (-O)' },
                  { id: 'intense', label: 'Aggressive (-A)' },
                  { id: 'udp', label: 'UDP Probe (-sU)' },
                  { id: 'ping', label: 'Ping Sweep Only (-sn)' },
                  { id: 'custom', label: 'Custom Flags' },
                ].map((opt) => (
                  <label key={opt.id} className="inline-flex items-center gap-1.5 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={scanTypesSelected.includes(opt.id)}
                      onChange={() => toggleScanOption(opt.id)}
                      className="rounded border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-900 text-emerald-600 focus:ring-emerald-500"
                    />
                    <span>{opt.label}</span>
                  </label>
                ))}
              </div>
            </div>

            {/* Right: Port Specification & Presets */}
            <div className="lg:col-span-6 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-zinc-500">Port Scope (-p or --top-ports)</span>
                <div className="flex flex-wrap gap-1">
                  {PORT_PRESETS.map((preset) => {
                    const isSelected =
                      (preset.portSpec && portSpec.trim() === preset.portSpec) ||
                      (!preset.portSpec && !portSpec.trim() && topPorts.trim() === preset.topPorts);
                    return (
                      <button
                        key={preset.id}
                        type="button"
                        disabled={isPingMode}
                        onClick={() => {
                          setPortSpec(preset.portSpec);
                          setTopPorts(preset.topPorts);
                        }}
                        className={clsx(
                          'px-2 py-0.5 rounded-md text-[11px] font-medium transition-colors border whitespace-nowrap disabled:opacity-40',
                          isSelected
                            ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/40'
                            : 'bg-zinc-50 dark:bg-zinc-950 text-zinc-600 dark:text-zinc-400 border-zinc-200 dark:border-zinc-800 hover:bg-zinc-100 dark:hover:bg-zinc-800'
                        )}
                      >
                        {preset.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                <div className="sm:col-span-2">
                  <input
                    type="text"
                    data-testid="nmap-portspec-input"
                    disabled={isPingMode}
                    value={portSpec}
                    onChange={(e) => {
                      setPortSpec(e.target.value);
                      if (e.target.value.trim()) setTopPorts('');
                    }}
                    placeholder="Custom ports: 22,80,443,8000-8080"
                    className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono focus:outline-none focus:border-emerald-500 disabled:opacity-50"
                  />
                </div>
                <div>
                  <input
                    type="number"
                    data-testid="nmap-topports-input"
                    disabled={isPingMode || Boolean(portSpec.trim())}
                    min={1}
                    max={1000}
                    value={topPorts}
                    onChange={(e) => setTopPorts(e.target.value)}
                    placeholder="Top N ports"
                    className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono tabular-nums focus:outline-none focus:border-emerald-500 disabled:opacity-50"
                    title="Number of top frequency ports (--top-ports)"
                  />
                </div>
              </div>

              {/* Discovery & Output Accuracy Flags */}
              <div className="flex flex-wrap gap-x-4 gap-y-1.5 text-xs text-zinc-600 dark:text-zinc-400 pt-0.5">
                <label className="inline-flex items-center gap-1.5 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    data-testid="nmap-flag-pn"
                    checked={skipHostDiscovery}
                    onChange={(e) => setSkipHostDiscovery(e.target.checked)}
                    className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-600 focus:ring-emerald-500"
                  />
                  <span>Skip Ping (-Pn)</span>
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={noDnsResolution}
                    onChange={(e) => setNoDnsResolution(e.target.checked)}
                    className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-600 focus:ring-emerald-500"
                  />
                  <span>No DNS (-n)</span>
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={openOnly}
                    onChange={(e) => setOpenOnly(e.target.checked)}
                    className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-600 focus:ring-emerald-500"
                  />
                  <span>Open Only (--open)</span>
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    data-testid="nmap-flag-reason"
                    checked={showReason}
                    onChange={(e) => setShowReason(e.target.checked)}
                    className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-600 focus:ring-emerald-500"
                  />
                  <span>Show Reason (--reason)</span>
                </label>
                <label
                  className="inline-flex items-center gap-1.5 cursor-pointer select-none text-emerald-700 dark:text-emerald-400 font-medium"
                  title="Automatically run a passive follow-up vulnerability detection scan on any open ports discovered by this scan"
                >
                  <input
                    type="checkbox"
                    data-testid="nmap-auto-vuln-toggle"
                    checked={autoRunVulnAudit}
                    onChange={(e) => setAutoRunVulnAudit(e.target.checked)}
                    className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-600 focus:ring-emerald-500"
                  />
                  <span>Auto Follow-Up Vuln Audit</span>
                </label>
              </div>
            </div>
          </div>

          {/* NSE Probe Scripts Row */}
          {!isPingMode && (
            <div className="pt-3 border-t border-zinc-200/80 dark:border-zinc-800/80 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-zinc-500">Service &amp; Security Probe Scripts (--script)</span>
                <button
                  type="button"
                  data-testid="nmap-advanced-toggle"
                  onClick={() => setShowAdvancedPanel((prev) => !prev)}
                  className="text-xs font-medium text-emerald-600 dark:text-emerald-400 hover:underline flex items-center gap-1"
                >
                  <Sliders size={12} />
                  {showAdvancedPanel ? 'Hide Timing & Retry Controls' : 'Timing, Retries & Rate Limits'}
                </button>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {NSE_SCRIPT_OPTIONS.map((sc) => {
                  const active = nseScripts.includes(sc.id);
                  return (
                    <button
                      key={sc.id}
                      type="button"
                      data-testid={`nmap-script-${sc.id}`}
                      onClick={() => toggleNseScript(sc.id)}
                      title={sc.hint}
                      className={clsx(
                        'px-2.5 py-1 rounded-lg text-xs font-mono border transition-colors whitespace-nowrap',
                        active
                          ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/40 font-semibold'
                          : 'bg-zinc-50 dark:bg-zinc-950 text-zinc-600 dark:text-zinc-400 border-zinc-200 dark:border-zinc-800 hover:bg-zinc-100 dark:hover:bg-zinc-800'
                      )}
                    >
                      {sc.label}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {/* Advanced Timing, Retries, Intensity & Rate Controls */}
          {showAdvancedPanel && (
            <div
              data-testid="nmap-advanced-panel"
              className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3.5 pt-3 border-t border-zinc-200/80 dark:border-zinc-800/80"
            >
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-500">Timing Template (-T0 to -T5)</label>
                <select
                  value={timingTemplate}
                  onChange={(e) => setTimingTemplate(e.target.value)}
                  className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs focus:outline-none focus:border-emerald-500"
                >
                  <option value="0">T0 (Paranoid) — Slowest, 3.5s timeout</option>
                  <option value="1">T1 (Sneaky) — Low concurrency, 2.5s timeout</option>
                  <option value="2">T2 (Polite) — Reduced bandwidth, 1.8s timeout</option>
                  <option value="3">T3 (Normal) — Balanced default, 1.4s timeout</option>
                  <option value="4">T4 (Aggressive) — Fast LAN/WAN, 0.95s timeout</option>
                  <option value="5">T5 (Insane) — Fastest, 0.55s timeout</option>
                </select>
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-500">Version Intensity (0–9)</label>
                <select
                  value={versionIntensity}
                  onChange={(e) => setVersionIntensity(e.target.value)}
                  className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono focus:outline-none focus:border-emerald-500"
                >
                  <option value="0">0 — Port mapping only (no banners)</option>
                  <option value="2">2 — Light banner &amp; HTTP HEAD</option>
                  <option value="5">5 — Standard service &amp; TLS probes</option>
                  <option value="6">6 — Enhanced banner + TLS + HTTP</option>
                  <option value="9">9 — Full probe intensity (all banners)</option>
                </select>
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-500">Max Retries (--max-retries)</label>
                <input
                  type="number"
                  min={0}
                  max={5}
                  value={maxRetries}
                  onChange={(e) => setMaxRetries(e.target.value)}
                  className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono tabular-nums focus:outline-none focus:border-emerald-500"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-500">Host Timeout (seconds)</label>
                <input
                  type="number"
                  min={5}
                  max={300}
                  value={hostTimeout}
                  onChange={(e) => setHostTimeout(e.target.value)}
                  className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono tabular-nums focus:outline-none focus:border-emerald-500"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-500">Min Rate (pkts/sec)</label>
                <input
                  type="number"
                  min={1}
                  max={100000}
                  value={minRate}
                  onChange={(e) => setMinRate(e.target.value)}
                  placeholder="Optional"
                  className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono tabular-nums focus:outline-none focus:border-emerald-500"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-500">Max Rate (pkts/sec)</label>
                <input
                  type="number"
                  min={1}
                  max={100000}
                  value={maxRate}
                  onChange={(e) => setMaxRate(e.target.value)}
                  placeholder="Optional"
                  className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono tabular-nums focus:outline-none focus:border-emerald-500"
                />
              </div>
            </div>
          )}

          {/* Custom Flags Input */}
          {scanTypesSelected.includes('custom') && (
            <div className="pt-2 border-t border-zinc-200/80 dark:border-zinc-800/80 space-y-1.5">
              <label className="block text-xs font-medium text-zinc-500">
                Additional Safe Flags (file read/write flags are blocked automatically)
              </label>
              <input
                type="text"
                value={customFlags}
                onChange={(e) => setCustomFlags(e.target.value)}
                placeholder="e.g. --version-all --script http-title,ssl-cert"
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3.5 py-2 text-xs font-mono focus:outline-none focus:border-emerald-500"
              />
            </div>
          )}
        </form>
      </div>

      {/* Real-Time Scan Progress Monitor */}
      {(loading || scanProgress.status === 'cancelled') && (() => {
        const pct = Math.max(0, Math.min(100, Math.round(scanProgress.percent)));
        const etaMs =
          loading && pct >= 10 && pct < 100 && elapsedMs > 400
            ? Math.round((elapsedMs / pct) * (100 - pct))
            : null;
        const activeStageIdx =
          scanProgress.phase === 'complete'
            ? SCAN_PIPELINE_STAGES.length
            : SCAN_PIPELINE_STAGES.findIndex((s) => s.id === scanProgress.phase);
        const isCancelled = !loading && scanProgress.status === 'cancelled';

        return (
          <section
            data-testid="nmap-progress-panel"
            aria-label="Real-time Nmap scan progress"
            className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4"
          >
            {/* Header: Status + Live Message + Percentage + Cancel */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-zinc-500">
                  <span className="font-semibold text-zinc-800 dark:text-zinc-200">
                    {isCancelled ? 'Scan Cancelled' : 'Live Scan Progress'}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span data-testid="nmap-progress-timing" className="inline-flex items-center gap-1 font-mono tabular-nums">
                    <Clock size={12} className="text-zinc-400" />
                    Elapsed {formatElapsedMs(elapsedMs)}
                    {etaMs !== null ? ` · ~${formatElapsedMs(etaMs)} remaining` : ''}
                  </span>
                </div>
                <div
                  data-testid="nmap-progress-message"
                  className={clsx(
                    'text-sm font-mono truncate flex items-center gap-2',
                    isCancelled ? 'text-amber-600 dark:text-amber-400' : 'text-emerald-600 dark:text-emerald-400'
                  )}
                >
                  {loading && <Loader2 className="animate-spin shrink-0" size={14} />}
                  <span className="truncate">{scanProgress.message || 'Scanning...'}</span>
                </div>
              </div>

              <div className="flex items-center gap-3 shrink-0">
                <div
                  data-testid="nmap-progress-percent"
                  className="text-2xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100"
                >
                  {pct}%
                </div>
                {loading && (
                  <button
                    type="button"
                    onClick={handleCancelScan}
                    className="px-3 py-1.5 rounded-lg text-xs font-medium border border-red-500/30 bg-red-500/10 hover:bg-red-500/20 text-red-600 dark:text-red-400 transition-colors flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <Square size={12} /> Cancel
                  </button>
                )}
              </div>
            </div>

            {/* Progress Bar Track */}
            <div
              role="progressbar"
              aria-valuenow={pct}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label="Nmap scan completion percentage"
              className="w-full bg-zinc-100 dark:bg-zinc-950 rounded-full h-2.5 overflow-hidden border border-zinc-200 dark:border-zinc-800"
            >
              <div
                data-testid="nmap-progress-bar"
                className={clsx(
                  'h-full rounded-full transition-[width] duration-200 ease-out',
                  isCancelled ? 'bg-amber-500' : 'bg-emerald-500'
                )}
                style={{ width: `${Math.max(2, pct)}%` }}
              />
            </div>

            {/* 4-Stage Scan Pipeline */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-0.5 text-xs">
              {SCAN_PIPELINE_STAGES.map((stage, idx) => {
                const isDone = activeStageIdx > idx;
                const isCurrent = activeStageIdx === idx && loading;
                return (
                  <div
                    key={stage.id}
                    className={clsx(
                      'flex items-center gap-2 px-3 py-2 rounded-xl border transition-colors',
                      isCurrent
                        ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-700 dark:text-emerald-300 font-medium'
                        : isDone
                        ? 'bg-zinc-50 dark:bg-zinc-950/80 border-zinc-200 dark:border-zinc-800 text-zinc-700 dark:text-zinc-300'
                        : 'bg-zinc-50/50 dark:bg-zinc-950/40 border-zinc-200/70 dark:border-zinc-800/70 text-zinc-400'
                    )}
                  >
                    {isDone ? (
                      <CheckCircle2 size={14} className="text-emerald-500 shrink-0" />
                    ) : isCurrent ? (
                      <Loader2 size={14} className="text-emerald-500 animate-spin shrink-0" />
                    ) : (
                      <span className="w-3.5 h-3.5 rounded-full border border-zinc-300 dark:border-zinc-700 shrink-0" />
                    )}
                    <span className="truncate">{stage.label}</span>
                  </div>
                );
              })}
            </div>

            {/* Live Counters Strip (Unboxed Tabular Telemetry) */}
            <div
              data-testid="nmap-progress-counters"
              className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs font-mono tabular-nums text-zinc-500 dark:text-zinc-400 pt-1 border-t border-zinc-200/80 dark:border-zinc-800/80"
            >
              {scanProgress.hostsTotal > 0 && (
                <span>
                  Target:{' '}
                  <strong className="text-zinc-800 dark:text-zinc-200">
                    {Math.max(1, scanProgress.hostIndex)}/{scanProgress.hostsTotal}
                  </strong>
                  {scanProgress.currentHost ? ` (${scanProgress.currentHost})` : ''}
                </span>
              )}
              {scanProgress.portsTotal > 0 && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>
                    Ports Probed:{' '}
                    <strong className="text-zinc-800 dark:text-zinc-200">
                      {scanProgress.portsProbed}/{scanProgress.portsTotal}
                    </strong>
                  </span>
                </>
              )}
              <span aria-hidden="true">·</span>
              <span>
                Open:{' '}
                <strong className="text-emerald-600 dark:text-emerald-400">{scanProgress.openFound}</strong>
              </span>
              <span aria-hidden="true">·</span>
              <span>
                Filtered:{' '}
                <strong className="text-amber-600 dark:text-amber-400">{scanProgress.filteredFound}</strong>
              </span>
              <span aria-hidden="true">·</span>
              <span>
                Closed:{' '}
                <strong className="text-zinc-700 dark:text-zinc-300">{scanProgress.closedFound}</strong>
              </span>
            </div>

            {/* Real-Time Open Port Discoveries Feed */}
            {scanProgress.liveDiscoveries.length > 0 && (
              <div
                data-testid="nmap-live-discoveries"
                className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3 space-y-1.5"
              >
                <div className="text-[11px] font-medium text-zinc-500">
                  Live Open Port Discoveries ({scanProgress.liveDiscoveries.length})
                </div>
                <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs font-mono tabular-nums">
                  {scanProgress.liveDiscoveries.map((d) => (
                    <span key={`${d.host}-${d.port}`} className="text-zinc-700 dark:text-zinc-300">
                      <span className="text-emerald-600 dark:text-emerald-400 font-semibold">
                        {d.port}/tcp
                      </span>{' '}
                      {d.service} <span className="text-zinc-400">({d.host} · {d.foundAtSec}s)</span>
                    </span>
                  ))}
                </div>
              </div>
            )}
          </section>
        );
      })()}

      {/* Error Message */}
      {error && (
        <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-xl p-4 text-sm flex items-start gap-3">
          <AlertTriangle size={18} className="mt-0.5 shrink-0" />
          <p>{error}</p>
        </div>
      )}

      {/* Scan Results */}
      {result && parsedResult && (
        <div data-testid="nmap-results-container" className="space-y-4">
          {/* Scan Summary Strip & Metrics */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Hosts Up / Total</div>
              <div className="text-xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100 mt-1">
                {result.meta?.hostsUp ?? parsedResult.hostsUp ?? parsedResult.hosts.filter((h) => h.status !== 'down').length}
                <span className="text-sm text-zinc-400 font-normal">
                  {' '}
                  / {result.meta?.hostsTotal ?? parsedResult.hostsTotal ?? parsedResult.hosts.length}
                </span>
              </div>
            </div>

            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Open Ports</div>
              <div className="text-xl font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400 mt-1">
                {result.meta?.openPortsTotal ?? totalOpenPortsAcrossNmap}
              </div>
            </div>

            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Filtered / Closed</div>
              <div className="text-xl font-bold font-mono tabular-nums text-zinc-800 dark:text-zinc-200 mt-1">
                {result.meta ? (
                  <>
                    <span className="text-amber-600 dark:text-amber-400">{result.meta.filteredPortsTotal}</span>
                    <span className="text-zinc-400 text-sm font-normal"> / {result.meta.closedPortsTotal}</span>
                  </>
                ) : (
                  '-'
                )}
              </div>
            </div>

            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Elapsed Time</div>
              <div className="text-xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100 mt-1">
                {result.meta?.elapsedSeconds ?? parsedResult.elapsedSeconds ?? '-'}s
              </div>
            </div>
          </div>

          {/* Accuracy & Engine Disclosure Notes */}
          {result.meta && result.meta.notes.length > 0 && (
            <div className="bg-zinc-50 dark:bg-zinc-900/70 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-xs text-zinc-600 dark:text-zinc-400 flex items-start gap-2.5">
              <Info size={15} className="text-sky-500 mt-0.5 shrink-0" />
              <div className="space-y-1">
                {result.meta.notes.map((note, idx) => (
                  <div key={idx}>{note}</div>
                ))}
              </div>
            </div>
          )}

          {/* Unresolved targets warning */}
          {parsedResult.unresolvedTargets.length > 0 && (
            <div className="bg-amber-500/10 border border-amber-500/20 text-amber-700 dark:text-amber-300 rounded-xl px-4 py-3 text-xs flex items-center gap-2">
              <AlertTriangle size={15} className="shrink-0" />
              <span>Failed to resolve DNS for: {parsedResult.unresolvedTargets.join(', ')}</span>
            </div>
          )}

          {/* Main Results Panel */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden">
            {/* Header */}
            <div className="px-6 py-4 border-b border-zinc-200 dark:border-zinc-800 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="flex items-center gap-3 min-w-0">
                {selectedHostIndex !== 'all' && parsedResult.hosts.length > 1 && (
                  <button
                    type="button"
                    onClick={() => setSelectedHostIndex('all')}
                    className="p-1.5 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-lg text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 transition-colors"
                    title="Back to all hosts list"
                  >
                    <ArrowLeft size={16} />
                  </button>
                )}
                <div className="min-w-0">
                  <h4 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 flex items-center gap-2 truncate">
                    {parsedResult.hosts.length > 1 && selectedHostIndex === 'all' ? (
                      <>
                        <Network size={16} className="text-emerald-500 shrink-0" />
                        <span>Scan Report ({parsedResult.hosts.length} Hosts)</span>
                      </>
                    ) : (
                      <>
                        <Terminal size={16} className="text-emerald-500 shrink-0" />
                        <span className="truncate">Scan Report: {currentHost?.host || result.target}</span>
                      </>
                    )}
                  </h4>
                  <div className="flex flex-wrap items-center gap-x-2 text-xs text-zinc-500 mt-0.5 font-mono tabular-nums">
                    <span>
                      {result.meta?.engine === 'nmap-binary'
                        ? 'Native Nmap Binary'
                        : 'Node TCP/TLS/Banner Engine'}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>
                      {parsedResult.hosts.length > 1 && selectedHostIndex === 'all'
                        ? `${totalOpenPortsAcrossNmap} open ports`
                        : `${currentHost?.ports.filter((p) => p.state === 'open').length || 0} open ports`}
                    </span>
                    {result.meta?.portsScannedPerHost ? (
                      <>
                        <span aria-hidden="true">·</span>
                        <span>{result.meta.portsScannedPerHost} ports/host probed</span>
                      </>
                    ) : null}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap gap-2 items-center shrink-0">
                <div className="flex bg-zinc-100 dark:bg-zinc-800 p-1 rounded-xl">
                  <button
                    type="button"
                    data-testid="nmap-view-parsed"
                    onClick={() => setViewMode('parsed')}
                    className={clsx(
                      'px-3 py-1.5 rounded-lg text-xs font-medium transition-all flex items-center gap-1.5 whitespace-nowrap',
                      viewMode === 'parsed'
                        ? 'bg-white dark:bg-zinc-700 text-emerald-600 dark:text-emerald-400 shadow-xs'
                        : 'text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300'
                    )}
                  >
                    <Table size={14} /> Parsed
                  </button>
                  <button
                    type="button"
                    data-testid="nmap-view-cards"
                    onClick={() => setViewMode('cards')}
                    className={clsx(
                      'px-3 py-1.5 rounded-lg text-xs font-medium transition-all flex items-center gap-1.5 whitespace-nowrap',
                      viewMode === 'cards'
                        ? 'bg-white dark:bg-zinc-700 text-emerald-600 dark:text-emerald-400 shadow-xs'
                        : 'text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300'
                    )}
                  >
                    <LayoutGrid size={14} />
                    <span>Host Cards</span>
                    {parsedResult.hosts.length > 0 && (
                      <span className="font-mono tabular-nums text-[11px] text-zinc-500 dark:text-zinc-400">
                        ({parsedResult.hosts.length})
                      </span>
                    )}
                  </button>
                  <button
                    type="button"
                    data-testid="nmap-view-compare"
                    onClick={() => {
                      setViewMode('compare');
                      if (!selectedBaselineId && savedSnapshots.length > 0) {
                        const matching =
                          savedSnapshots.find(
                            (s) => s.target.trim().toLowerCase() === result.target.trim().toLowerCase() && s.date !== result.date
                          ) || savedSnapshots.find((s) => s.date !== result.date);
                        if (matching) setSelectedBaselineId(matching.id);
                      }
                    }}
                    className={clsx(
                      'px-3 py-1.5 rounded-lg text-xs font-medium transition-all flex items-center gap-1.5 whitespace-nowrap',
                      viewMode === 'compare'
                        ? 'bg-white dark:bg-zinc-700 text-emerald-600 dark:text-emerald-400 shadow-xs'
                        : 'text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300'
                    )}
                  >
                    <GitCompare size={14} />
                    <span>Compare</span>
                    {diffReport && (diffReport.totalAdded > 0 || diffReport.totalRemoved > 0) && (
                      <span className="font-mono tabular-nums text-[11px] font-semibold">
                        (<span className="text-emerald-600 dark:text-emerald-400">+{diffReport.totalAdded}</span>/
                        <span className="text-red-600 dark:text-red-400">-{diffReport.totalRemoved}</span>)
                      </span>
                    )}
                  </button>
                  <button
                    type="button"
                    data-testid="nmap-view-vuln"
                    onClick={() => setViewMode('vuln')}
                    className={clsx(
                      'px-3 py-1.5 rounded-lg text-xs font-medium transition-all flex items-center gap-1.5 whitespace-nowrap',
                      viewMode === 'vuln'
                        ? 'bg-white dark:bg-zinc-700 text-emerald-600 dark:text-emerald-400 shadow-xs'
                        : 'text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300'
                    )}
                  >
                    {vulnAuditProgress.status === 'running' ? (
                      <Loader2 size={14} className="animate-spin" />
                    ) : (
                      <ShieldAlert size={14} />
                    )}
                    <span>Vuln Audit</span>
                    {vulnAuditReport && (
                      <span
                        data-testid="nmap-vuln-tab-count"
                        className={clsx(
                          'font-mono tabular-nums text-[11px] font-semibold',
                          vulnAuditReport.summary.critical > 0 || vulnAuditReport.summary.high > 0
                            ? 'text-red-600 dark:text-red-400'
                            : vulnAuditReport.summary.medium > 0
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-emerald-600 dark:text-emerald-400'
                        )}
                      >
                        ({vulnAuditReport.summary.total})
                      </span>
                    )}
                  </button>
                  <button
                    type="button"
                    data-testid="nmap-view-raw"
                    onClick={() => setViewMode('raw')}
                    className={clsx(
                      'px-3 py-1.5 rounded-lg text-xs font-medium transition-all flex items-center gap-1.5 whitespace-nowrap',
                      viewMode === 'raw'
                        ? 'bg-white dark:bg-zinc-700 text-emerald-600 dark:text-emerald-400 shadow-xs'
                        : 'text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300'
                    )}
                  >
                    <FileText size={14} /> Raw
                  </button>
                </div>

                {openTargetsForVulnAudit.length > 0 && (
                  <button
                    type="button"
                    data-testid="nmap-run-vuln-btn"
                    disabled={vulnAuditProgress.status === 'running'}
                    onClick={() => void runVulnAudit(openTargetsForVulnAudit, { switchToTab: true })}
                    className="px-2.5 py-1.5 text-xs font-medium text-amber-700 dark:text-amber-300 bg-amber-500/10 hover:bg-amber-500/20 rounded-lg transition-colors border border-amber-500/30 flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
                    title="Run a passive follow-up vulnerability detection scan on discovered open ports"
                  >
                    {vulnAuditProgress.status === 'running' ? (
                      <Loader2 size={13} className="animate-spin" />
                    ) : (
                      <ShieldAlert size={13} />
                    )}
                    <span>
                      {vulnAuditProgress.status === 'running'
                        ? 'Auditing...'
                        : `Vuln Scan (${openTargetsForVulnAudit.length} open)`}
                    </span>
                  </button>
                )}

                <button
                  type="button"
                  data-testid="nmap-save-snapshot-btn"
                  onClick={handleOpenSaveBaseline}
                  className="px-2.5 py-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-300 bg-emerald-500/10 hover:bg-emerald-500/20 rounded-lg transition-colors border border-emerald-500/30 flex items-center gap-1.5 whitespace-nowrap"
                >
                  <BookmarkPlus size={13} /> Save Baseline
                </button>

                <button
                  type="button"
                  onClick={() => downloadJson(result, `nmap-scan-${result.target.replace(/[^a-zA-Z0-9]/g, '_')}`)}
                  className="px-2.5 py-1.5 text-xs text-zinc-700 dark:text-zinc-300 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-lg transition-colors border border-zinc-200 dark:border-zinc-700 flex items-center gap-1"
                >
                  <Download size={13} /> JSON
                </button>
                <button
                  type="button"
                  onClick={exportAllToCsv}
                  className="px-2.5 py-1.5 text-xs text-zinc-700 dark:text-zinc-300 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-lg transition-colors border border-zinc-200 dark:border-zinc-700 flex items-center gap-1"
                >
                  <Download size={13} /> CSV
                </button>
                <button
                  type="button"
                  onClick={exportRawTxt}
                  className="px-2.5 py-1.5 text-xs text-zinc-700 dark:text-zinc-300 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-lg transition-colors border border-zinc-200 dark:border-zinc-700 flex items-center gap-1"
                >
                  <Download size={13} /> .nmap
                </button>
              </div>
            </div>

            {/* Inline Save Baseline Bar */}
            {showSaveBaselineForm && (
              <form
                data-testid="nmap-save-baseline-form"
                onSubmit={handleSaveBaselineSubmit}
                className="px-6 py-3 bg-zinc-50 dark:bg-zinc-950 border-b border-zinc-200 dark:border-zinc-800 flex flex-col sm:flex-row sm:items-center gap-2.5"
              >
                <label
                  htmlFor="nmap-baseline-label-input"
                  className="text-xs font-medium text-zinc-700 dark:text-zinc-300 whitespace-nowrap flex items-center gap-1.5"
                >
                  <BookmarkPlus size={14} className="text-emerald-500 shrink-0" />
                  Baseline Name:
                </label>
                <input
                  id="nmap-baseline-label-input"
                  data-testid="nmap-baseline-label-input"
                  type="text"
                  value={baselineLabelInput}
                  onChange={(e) => setBaselineLabelInput(e.target.value)}
                  placeholder="e.g. Prod Edge Pre-Change"
                  maxLength={80}
                  autoFocus
                  className="flex-1 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                />
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="submit"
                    data-testid="nmap-confirm-save-baseline-btn"
                    className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium rounded-lg transition-colors inline-flex items-center gap-1"
                  >
                    <Check size={13} /> Save Snapshot
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowSaveBaselineForm(false)}
                    className="px-2.5 py-1.5 text-xs text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-200/70 dark:hover:bg-zinc-800 rounded-lg transition-colors"
                  >
                    Cancel
                  </button>
                </div>
              </form>
            )}

            {/* Body */}
            <div className="p-6">
              {viewMode === 'cards' ? (
                <NmapHostSummaryCards
                  rawOutput={result.output}
                  onInspectHostPorts={(idx) => {
                    setSelectedHostIndex(idx);
                    setViewMode('parsed');
                  }}
                />
              ) : viewMode === 'compare' ? (
                <NmapScanComparePanel
                  currentResult={result}
                  savedSnapshots={savedSnapshots}
                  historySnapshots={historySnapshots}
                  selectedBaselineId={selectedBaselineId}
                  onSelectBaseline={setSelectedBaselineId}
                  onDeleteSnapshot={handleDeleteSnapshot}
                  onOpenSaveBaseline={handleOpenSaveBaseline}
                  diffReport={diffReport}
                />
              ) : viewMode === 'vuln' ? (
                <NmapVulnAuditPanel
                  openTargets={openTargetsForVulnAudit}
                  report={vulnAuditReport}
                  progress={vulnAuditProgress}
                  error={vulnAuditError}
                  initialPortFilter={vulnAuditPortFilter}
                  onClearInitialPortFilter={() => setVulnAuditPortFilter(null)}
                  onRunAudit={() => void runVulnAudit(openTargetsForVulnAudit)}
                  onCancelAudit={handleCancelVulnAudit}
                />
              ) : viewMode === 'raw' ? (
                <div className="bg-zinc-950 rounded-xl p-4 overflow-x-auto border border-zinc-800">
                  <pre data-testid="nmap-raw-output" className="font-mono text-xs text-emerald-400 whitespace-pre-wrap leading-relaxed">
                    {result.output}
                  </pre>
                </div>
              ) : parsedResult.hosts.length > 1 && selectedHostIndex === 'all' ? (
                /* Multi-Host Summary Table */
                <div className="space-y-4">
                  <div className="flex flex-col sm:flex-row gap-2 justify-between">
                    <div className="relative flex-1">
                      <Search size={14} className="absolute left-3 top-2.5 text-zinc-400" />
                      <input
                        type="text"
                        placeholder="Filter hosts by IP, hostname, or OS..."
                        value={hostSearchTerm}
                        onChange={(e) => setHostSearchTerm(e.target.value)}
                        className="w-full pl-9 pr-4 py-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs focus:outline-none focus:border-emerald-500"
                      />
                    </div>
                    <button
                      type="button"
                      onClick={() => setFilterActiveOnly(!filterActiveOnly)}
                      className={clsx(
                        'px-3 py-2 rounded-xl text-xs font-medium flex items-center gap-1.5 transition-colors border whitespace-nowrap',
                        filterActiveOnly
                          ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30'
                          : 'bg-zinc-50 dark:bg-zinc-950 text-zinc-600 dark:text-zinc-400 border-zinc-200 dark:border-zinc-800 hover:bg-zinc-100 dark:hover:bg-zinc-800'
                      )}
                    >
                      <Filter size={13} />
                      Open Ports Only ({parsedResult.hosts.filter((h) => h.ports.some((p) => p.state === 'open')).length})
                    </button>
                  </div>

                  <div className="border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-x-auto">
                    <table className="w-full text-xs text-left">
                      <thead className="bg-zinc-50 dark:bg-zinc-950 text-zinc-500 border-b border-zinc-200 dark:border-zinc-800">
                        <tr>
                          <th className="px-4 py-3 font-medium">Host / IP</th>
                          <th className="px-4 py-3 font-medium">Status</th>
                          <th className="px-4 py-3 font-medium">Latency</th>
                          <th className="px-4 py-3 font-medium">Open Services</th>
                          <th className="px-4 py-3 font-medium">OS / Banner Hint</th>
                          <th className="px-4 py-3 font-medium text-right">Inspect</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
                        {filteredNmapHosts.length === 0 ? (
                          <tr>
                            <td colSpan={6} className="px-4 py-8 text-center text-zinc-500">
                              No hosts match your filter.
                            </td>
                          </tr>
                        ) : (
                          filteredNmapHosts.map((h) => {
                            const originalIdx = parsedResult.hosts.findIndex((item) => item.host === h.host);
                            const openPorts = h.ports.filter((p) => p.state === 'open');
                            return (
                              <tr key={h.host} className="hover:bg-zinc-50 dark:hover:bg-zinc-900/50 transition-colors">
                                <td className="px-4 py-3 font-mono font-medium text-zinc-900 dark:text-zinc-100">
                                  {h.host}
                                </td>
                                <td className="px-4 py-3">
                                  {h.status === 'down' ? (
                                    <span className="inline-flex items-center gap-1 text-red-600 dark:text-red-400 font-medium">
                                      <XCircle size={13} /> Down
                                    </span>
                                  ) : (
                                    <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium">
                                      <CheckCircle2 size={13} /> Up
                                    </span>
                                  )}
                                </td>
                                <td className="px-4 py-3 font-mono tabular-nums text-zinc-500">{h.latency || '-'}</td>
                                <td className="px-4 py-3 font-mono text-zinc-700 dark:text-zinc-300">
                                  {openPorts.length > 0 ? (
                                    <span>
                                      {openPorts
                                        .slice(0, 5)
                                        .map((op) => `${op.port}/${op.service}`)
                                        .join(' · ')}
                                      {openPorts.length > 5 ? ` (+${openPorts.length - 5})` : ''}
                                    </span>
                                  ) : (
                                    <span className="text-zinc-400 font-sans">
                                      {h.status === 'down' ? 'Unreachable' : 'No open ports'}
                                    </span>
                                  )}
                                </td>
                                <td className="px-4 py-3 text-zinc-500 truncate max-w-xs" title={h.os || '-'}>
                                  {h.os || '-'}
                                </td>
                                <td className="px-4 py-3 text-right">
                                  <button
                                    type="button"
                                    onClick={() => setSelectedHostIndex(originalIdx)}
                                    className="text-xs px-2.5 py-1 bg-zinc-100 dark:bg-zinc-800 hover:bg-emerald-500 hover:text-white dark:hover:text-zinc-950 rounded-lg transition-colors font-medium text-zinc-700 dark:text-zinc-300"
                                  >
                                    Inspect
                                  </button>
                                </td>
                              </tr>
                            );
                          })
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              ) : currentHost ? (
                /* Single Host Detailed View */
                <div className="space-y-5">
                  {parsedResult.hosts.length > 1 && (
                    <div className="p-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl flex items-center justify-between text-xs">
                      <div className="flex items-center gap-2">
                        <span className="text-zinc-500">Host:</span>
                        <select
                          value={selectedHostIndex}
                          onChange={(e) => setSelectedHostIndex(e.target.value === 'all' ? 'all' : Number(e.target.value))}
                          className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-2 py-1 text-xs font-mono font-medium focus:outline-none focus:border-emerald-500"
                        >
                          <option value="all">All Hosts Summary</option>
                          {parsedResult.hosts.map((h, idx) => (
                            <option key={h.host} value={idx}>
                              {h.host} ({h.status === 'down' ? 'down' : `${h.ports.filter((p) => p.state === 'open').length} open`})
                            </option>
                          ))}
                        </select>
                      </div>
                      <button
                        type="button"
                        onClick={() => setSelectedHostIndex('all')}
                        className="text-emerald-600 dark:text-emerald-400 hover:underline font-medium"
                      >
                        All hosts
                      </button>
                    </div>
                  )}

                  {/* Host Metadata Strip */}
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
                    <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 p-4 rounded-xl">
                      <div className="flex items-center gap-1.5 text-zinc-500 mb-1 text-xs font-medium">
                        <Server size={13} /> Host &amp; Status
                      </div>
                      <div className="font-mono text-sm text-zinc-900 dark:text-zinc-100 truncate" title={currentHost.host}>
                        {currentHost.hostname || currentHost.host}
                      </div>
                      <div className="mt-1 text-xs font-mono text-zinc-500 flex items-center gap-2">
                        {currentHost.ip && <span>{currentHost.ip}</span>}
                        <span
                          className={
                            currentHost.status === 'down'
                              ? 'text-red-500 font-semibold'
                              : 'text-emerald-600 dark:text-emerald-400 font-semibold'
                          }
                        >
                          {currentHost.status === 'down' ? 'Host Down' : 'Host Up'}
                        </span>
                      </div>
                    </div>

                    <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 p-4 rounded-xl">
                      <div className="flex items-center gap-1.5 text-zinc-500 mb-1 text-xs font-medium">
                        <Activity size={13} /> Network RTT
                      </div>
                      <div className="font-mono tabular-nums text-sm text-zinc-900 dark:text-zinc-100">
                        {currentHost.latency || (currentHost.status === 'down' ? 'No response' : 'User-set (-Pn)')}
                      </div>
                      {currentHost.statusReason && (
                        <div className="mt-1 text-xs text-zinc-500 font-mono">Reason: {currentHost.statusReason}</div>
                      )}
                    </div>

                    <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 p-4 rounded-xl lg:col-span-2">
                      <div className="flex items-center gap-1.5 text-zinc-500 mb-1 text-xs font-medium">
                        <Monitor size={13} /> OS &amp; Stack Evidence
                      </div>
                      <div className="font-mono text-xs text-zinc-900 dark:text-zinc-100 leading-relaxed">
                        {currentHost.os || 'No OS signature exposed in probed service banners'}
                      </div>
                      {currentHost.notShownSummary && (
                        <div className="mt-1 text-xs text-zinc-500 font-mono">
                          Not shown: {currentHost.notShownSummary}
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Ports Filter Toolbar */}
                  {currentHost.ports.length > 0 && (
                    <div className="flex flex-col sm:flex-row gap-2.5 items-stretch sm:items-center justify-between">
                      <div className="relative flex-1 max-w-md">
                        <Search size={14} className="absolute left-3 top-2.5 text-zinc-400" />
                        <input
                          type="text"
                          data-testid="nmap-port-search"
                          value={portSearchTerm}
                          onChange={(e) => setPortSearchTerm(e.target.value)}
                          placeholder="Filter ports by number, service, version, or script output..."
                          className="w-full pl-9 pr-3 py-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs focus:outline-none focus:border-emerald-500"
                        />
                      </div>

                      <div className="flex items-center gap-1 p-1 bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs">
                        {(['all', 'open', 'filtered', 'closed'] as const).map((st) => (
                          <button
                            key={st}
                            type="button"
                            onClick={() => setPortStateFilter(st)}
                            className={clsx(
                              'px-2.5 py-1 rounded-lg font-medium capitalize transition-colors whitespace-nowrap',
                              portStateFilter === st
                                ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                                : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                            )}
                          >
                            {st}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Active Baseline Drift Banner in Parsed View */}
                  {diffReport && currentHostDiff && (
                    <div
                      data-testid="nmap-parsed-diff-banner"
                      className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-4 py-2.5 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
                    >
                      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                        <span className="inline-flex items-center gap-1.5 text-zinc-600 dark:text-zinc-400">
                          <GitCompare size={13} className="text-emerald-500" />
                          Compared vs <strong className="font-mono text-zinc-800 dark:text-zinc-200">{diffReport.baselineLabel}</strong>:
                        </span>
                        <span className="font-mono tabular-nums font-semibold text-emerald-600 dark:text-emerald-400">
                          +{currentHostDiff.addedPorts.length} added
                        </span>
                        <span className="text-zinc-400" aria-hidden="true">·</span>
                        <span className="font-mono tabular-nums font-semibold text-red-600 dark:text-red-400">
                          -{currentHostDiff.removedPorts.length} removed
                        </span>
                        {currentHostDiff.changedPorts.length > 0 && (
                          <>
                            <span className="text-zinc-400" aria-hidden="true">·</span>
                            <span className="font-mono tabular-nums font-semibold text-amber-600 dark:text-amber-400">
                              ~{currentHostDiff.changedPorts.length} changed
                            </span>
                          </>
                        )}
                      </div>
                      <button
                        type="button"
                        onClick={() => setViewMode('compare')}
                        className="text-xs font-medium text-emerald-600 dark:text-emerald-400 hover:underline whitespace-nowrap self-start sm:self-auto"
                      >
                        Open Full Diff View →
                      </button>
                    </div>
                  )}

                  {/* Ports Table */}
                  {currentHost.ports.length > 0 ? (
                    <div className="border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-x-auto">
                      <table data-testid="nmap-ports-table" className="w-full text-xs text-left">
                        <thead className="bg-zinc-50 dark:bg-zinc-950 text-zinc-500 border-b border-zinc-200 dark:border-zinc-800">
                          <tr>
                            <th className="px-4 py-3 font-medium">Port</th>
                            <th className="px-4 py-3 font-medium">State</th>
                            <th className="px-4 py-3 font-medium">Service</th>
                            <th className="px-4 py-3 font-medium">Reason</th>
                            <th className="px-4 py-3 font-medium">Detected Version / Banner</th>
                            <th className="px-4 py-3 font-medium text-right">Exposure</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
                          {filteredHostPorts.length === 0 ? (
                            <tr>
                              <td colSpan={6} className="px-4 py-6 text-center text-zinc-500">
                                No ports match your search or state filter.
                              </td>
                            </tr>
                          ) : (
                            filteredHostPorts.map((port, idx) => {
                              const exposure = getPortExposure(port);
                              const portDiffStatus =
                                port.state === 'open'
                                  ? currentHostPortDiffMap.get(`${port.port}/${port.protocol.toLowerCase()}`)
                                  : undefined;
                              return (
                                <React.Fragment key={`${port.port}-${port.protocol}-${idx}`}>
                                  <tr
                                    data-testid="nmap-port-row"
                                    className={clsx(
                                      'transition-colors',
                                      portDiffStatus === 'added'
                                        ? 'bg-emerald-500/[0.05] hover:bg-emerald-500/[0.09]'
                                        : portDiffStatus === 'changed'
                                        ? 'bg-amber-500/[0.05] hover:bg-amber-500/[0.09]'
                                        : 'hover:bg-zinc-50 dark:hover:bg-zinc-900/50'
                                    )}
                                  >
                                    <td className="px-4 py-3 font-mono tabular-nums font-semibold text-zinc-900 dark:text-zinc-100 whitespace-nowrap">
                                      <div className="inline-flex items-center gap-2">
                                        <span>
                                          {port.port}/{port.protocol}
                                        </span>
                                        {portDiffStatus === 'added' && (
                                          <span
                                            data-testid="nmap-parsed-port-added"
                                            className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30"
                                          >
                                            <Plus size={10} /> Added
                                          </span>
                                        )}
                                        {portDiffStatus === 'changed' && (
                                          <span
                                            data-testid="nmap-parsed-port-changed"
                                            className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/30"
                                          >
                                            ~ Changed
                                          </span>
                                        )}
                                      </div>
                                    </td>
                                    <td className="px-4 py-3 whitespace-nowrap">
                                      <span
                                        className={clsx(
                                          'font-mono font-semibold',
                                          port.state === 'open'
                                            ? 'text-emerald-600 dark:text-emerald-400'
                                            : port.state === 'filtered'
                                            ? 'text-amber-600 dark:text-amber-400'
                                            : 'text-red-600 dark:text-red-400'
                                        )}
                                      >
                                        {port.state}
                                      </span>
                                    </td>
                                    <td className="px-4 py-3 font-mono font-medium text-zinc-800 dark:text-zinc-200 whitespace-nowrap">
                                      {port.service}
                                    </td>
                                    <td className="px-4 py-3 font-mono text-zinc-500 whitespace-nowrap">
                                      {port.reason || '-'}
                                    </td>
                                    <td className="px-4 py-3 font-mono text-zinc-700 dark:text-zinc-300 break-words max-w-md">
                                      {port.version || '-'}
                                    </td>
                                    <td className="px-4 py-3 text-right whitespace-nowrap">
                                      {port.state === 'open' ? (() => {
                                        const vulnInfo = currentHostVulnByPort.get(
                                          `${port.port}/${port.protocol.toLowerCase()}`
                                        );
                                        if (vulnInfo) {
                                          return (
                                            <button
                                              type="button"
                                              data-testid="nmap-parsed-port-vuln-badge"
                                              onClick={() => {
                                                setVulnAuditPortFilter(port.port);
                                                setViewMode('vuln');
                                              }}
                                              className={clsx(
                                                'inline-flex items-center gap-1 px-2 py-0.5 rounded-md font-mono text-[11px] font-semibold border transition-colors',
                                                vulnInfo.count === 0
                                                  ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/30 hover:bg-emerald-500/20'
                                                  : vulnInfo.highestSeverity === 'critical' || vulnInfo.highestSeverity === 'high'
                                                  ? 'bg-red-500/10 text-red-700 dark:text-red-300 border-red-500/30 hover:bg-red-500/20'
                                                  : vulnInfo.highestSeverity === 'medium'
                                                  ? 'bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/30 hover:bg-amber-500/20'
                                                  : 'bg-sky-500/10 text-sky-700 dark:text-sky-300 border-sky-500/30 hover:bg-sky-500/20'
                                              )}
                                              title="Click to inspect vulnerability audit findings for this port"
                                            >
                                              {vulnInfo.count === 0 ? (
                                                <>
                                                  <CheckCircle2 size={11} /> Clean
                                                </>
                                              ) : (
                                                <>
                                                  <ShieldAlert size={11} /> {vulnInfo.count}{' '}
                                                  {vulnInfo.count === 1 ? 'finding' : 'findings'}
                                                </>
                                              )}
                                            </button>
                                          );
                                        }
                                        return (
                                          <span
                                            className={clsx(
                                              'inline-flex items-center gap-1 font-medium',
                                              exposure.level === 'high'
                                                ? 'text-red-600 dark:text-red-400'
                                                : exposure.level === 'caution'
                                                ? 'text-amber-600 dark:text-amber-400'
                                                : 'text-zinc-500 dark:text-zinc-400'
                                            )}
                                          >
                                            {exposure.level === 'high' && <ShieldAlert size={13} />}
                                            {exposure.label}
                                          </span>
                                        );
                                      })() : (
                                        <span className="text-zinc-400">-</span>
                                      )}
                                    </td>
                                  </tr>
                                  {port.scripts && port.scripts.length > 0 && (
                                    <tr className="bg-zinc-50/70 dark:bg-zinc-950/60">
                                      <td colSpan={6} className="px-5 py-3 border-t border-zinc-100 dark:border-zinc-800/60">
                                        <div className="space-y-2">
                                          {port.scripts.map((script, sIdx) => (
                                            <div key={sIdx} className="text-xs font-mono">
                                              <div className="text-emerald-600 dark:text-emerald-400 font-semibold mb-0.5">
                                                {script.name}
                                              </div>
                                              <div className="space-y-0.5 pl-3 text-zinc-600 dark:text-zinc-400">
                                                {script.output.map((line, lIdx) => (
                                                  <div
                                                    key={lIdx}
                                                    className={clsx(
                                                      'whitespace-pre-wrap break-words',
                                                      line.startsWith('FINDING:') && 'text-red-600 dark:text-red-400 font-semibold',
                                                      line.startsWith('NOTE:') && 'text-amber-600 dark:text-amber-400'
                                                    )}
                                                  >
                                                    {line}
                                                  </div>
                                                ))}
                                              </div>
                                            </div>
                                          ))}
                                        </div>
                                      </td>
                                    </tr>
                                  )}
                                </React.Fragment>
                              );
                            })
                          )}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <div className="p-6 text-center text-xs text-zinc-500 border border-zinc-200 dark:border-zinc-800 rounded-xl space-y-1">
                      <div className="font-medium text-zinc-700 dark:text-zinc-300">
                        {currentHost.status === 'down'
                          ? `${currentHost.host} did not respond to host discovery probes.`
                          : `No open ports detected on ${currentHost.host}.`}
                      </div>
                      {currentHost.status === 'down' ? (
                        <div>If this host blocks ping probes behind a firewall, enable Skip Ping (-Pn) and re-run.</div>
                      ) : currentHost.notShownSummary ? (
                        <div className="font-mono">{currentHost.notShownSummary}</div>
                      ) : null}
                    </div>
                  )}

                  {/* Removed Open Ports Since Baseline Callout in Parsed View */}
                  {currentHostDiff && currentHostDiff.removedPorts.length > 0 && (
                    <div
                      data-testid="nmap-parsed-removed-ports"
                      className="border border-red-500/25 bg-red-500/[0.04] rounded-xl p-4 space-y-2.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="text-xs font-semibold text-red-700 dark:text-red-300 flex items-center gap-1.5">
                          <Minus size={14} />
                          Removed Open Ports Since Baseline ({currentHostDiff.removedPorts.length})
                        </div>
                        <span className="text-[11px] font-mono text-zinc-500">
                          Present in &ldquo;{diffReport?.baselineLabel}&rdquo;, no longer open
                        </span>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        {currentHostDiff.removedPorts.map((entry) => (
                          <div
                            key={`${entry.port}-${entry.protocol}`}
                            data-testid="nmap-parsed-port-removed"
                            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-red-500/30 bg-white dark:bg-zinc-900 text-xs font-mono text-red-700 dark:text-red-300"
                          >
                            <Minus size={11} />
                            <span className="font-semibold tabular-nums line-through">
                              {entry.port}/{entry.protocol}
                            </span>
                            <span className="text-zinc-500">
                              ({entry.baselineService || 'unknown'}
                              {entry.baselineVersion ? ` — ${entry.baselineVersion}` : ''})
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Host Scripts */}
                  {currentHost.hostScripts && currentHost.hostScripts.length > 0 && (
                    <div className="border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-hidden">
                      <div className="bg-zinc-50 dark:bg-zinc-950 px-4 py-2.5 border-b border-zinc-200 dark:border-zinc-800 font-medium text-xs text-zinc-700 dark:text-zinc-300">
                        Host Script Results
                      </div>
                      <div className="p-4 space-y-3 bg-white dark:bg-zinc-900">
                        {currentHost.hostScripts.map((script, sIdx) => (
                          <div key={sIdx} className="text-xs font-mono space-y-1">
                            <div className="text-emerald-600 dark:text-emerald-400 font-semibold">{script.name}</div>
                            {script.output.map((line, lIdx) => (
                              <div key={lIdx} className="text-zinc-600 dark:text-zinc-400 pl-3 whitespace-pre-wrap">
                                {line}
                              </div>
                            ))}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              ) : (
                <div className="bg-zinc-950 rounded-xl p-4 overflow-x-auto border border-zinc-800">
                  <pre className="font-mono text-xs text-emerald-400 whitespace-pre-wrap">{result.output}</pre>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
