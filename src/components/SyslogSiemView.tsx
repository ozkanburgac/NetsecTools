import React, { useState, useEffect, useRef, useCallback, useMemo } from 'react';
import {
  Radio,
  Search,
  Filter,
  ShieldAlert,
  Play,
  Square,
  RefreshCw,
  Trash2,
  Download,
  Copy,
  Check,
  Plus,
  Send,
  Server,
  Terminal,
  Activity,
  ChevronDown,
  ChevronRight,
  AlertTriangle,
  CheckCircle2,
  Sliders,
  Layers,
  Database,
  ExternalLink,
  Pause,
  BellRing,
  Flame,
  Pencil,
  CheckCheck,
  Zap,
  Clock,
  GitBranch,
  Shield,
  Network,
  Braces,
  Lock,
  LockOpen,
  ShieldBan,
  Bookmark,
  Bell,
  Briefcase,
  FileDown,
} from 'lucide-react';
import { useToast } from './Toast';
import { useSocAuth } from '../context/SocAuthContext';
import { exportSiemExecutiveDigestPdf, type PdfExecutiveSummaryPayload } from '../utils/siemPdfReports';
import SyslogCustomParsersPanel, {
  type SyslogCustomParser,
  type GrokTokenDefinition,
  type CustomParserTemplate,
} from './SyslogCustomParsersPanel';
import SyslogResponsePanel from './SyslogResponsePanel';
import FirewallBlockModal from './FirewallBlockModal';

type SyslogRuleGroupBy = 'extracted_ip' | 'source_ip' | 'hostname' | 'global';
type SyslogAlertStatus = 'open' | 'acknowledged' | 'resolved';
type SyslogCorrelationStatus = 'open' | 'investigating' | 'resolved';
type SiemAlertSeverity = 'Critical' | 'High' | 'Medium' | 'Low';
type SyslogDeviceType = 'firewall' | 'router' | 'switch' | 'ids_waf' | 'server' | 'container' | 'unknown';
type NormalizedSecurityAction =
  | 'allow'
  | 'deny'
  | 'drop'
  | 'block'
  | 'alert'
  | 'auth_fail'
  | 'auth_ok'
  | 'privesc'
  | 'config_change'
  | 'other';

interface CorrelationPlaybookDef {
  id: string;
  name: string;
  description: string;
  mitreTactic: string;
  severity: SiemAlertSeverity;
  windowSeconds: number;
  cooldownSeconds: number;
  requiredStages: string[];
  hitCount: number;
}

interface CorrelationTimelineEntry {
  eventId: number;
  receivedAt: string;
  hostname: string;
  vendor: string;
  deviceType: SyslogDeviceType;
  appName: string;
  action: NormalizedSecurityAction;
  srcIp: string | null;
  dstIp: string | null;
  dstPort: number | null;
  stageLabel: string;
  message: string;
}

interface SyslogCorrelationRecord {
  id: string;
  createdAt: string;
  createdAtMs: number;
  playbookId: string;
  playbookName: string;
  mitreTactic: string;
  severity: SiemAlertSeverity;
  entityKey: string;
  distinctHosts: string[];
  distinctDeviceTypes: SyslogDeviceType[];
  distinctPorts: number[];
  eventCount: number;
  stageSummary: string;
  timeline: CorrelationTimelineEntry[];
  eventIds: number[];
  status: SyslogCorrelationStatus;
  updatedAt: string | null;
}

interface SyslogEventRecord {
  id: number;
  receivedAt: string;
  receivedAtMs: number;
  timestamp: string;
  sourceIp: string;
  sourcePort: number;
  protocol: 'UDP' | 'TCP' | 'HTTP';
  rfcVersion: 'RFC5424' | 'RFC3164' | 'RAW';
  facility: number;
  facilityName: string;
  severity: number;
  severityName: string;
  hostname: string;
  appName: string;
  procId: string;
  msgId: string;
  structuredData: string;
  message: string;
  rawMessage: string;
  extractedIps: string[];
  deviceType?: SyslogDeviceType;
  vendor?: string;
  action?: NormalizedSecurityAction;
  srcIp?: string | null;
  dstIp?: string | null;
  srcPort?: number | null;
  dstPort?: number | null;
  netProto?: string | null;
  matchedParserId?: string | null;
  matchedParserName?: string | null;
  parsedFields?: Record<string, string>;
  matchedRuleId: string | null;
  matchedRuleName: string | null;
  alertSeverity: SiemAlertSeverity | null;
  iocMatch?: {
    indicator: string;
    recordId: string;
    verdict: 'Malicious' | 'Suspicious' | 'Benign' | 'Unknown';
    severity: string;
    confidence: number;
    malwareFamily: string;
    threatActor: string;
    tags: string[];
  } | null;
}

interface SavedLogQueryRecord {
  id: string;
  name: string;
  description: string;
  filters: {
    search?: string;
    severity?: string;
    facility?: string;
    protocol?: string;
    deviceType?: string;
    host?: string;
    alertsOnly?: boolean;
    iocOnly?: boolean;
  };
  createdAt: string;
}

interface SyslogDetectionRule {
  id: string;
  name: string;
  description: string;
  pattern: string;
  isRegex: boolean;
  minSeverity: number;
  facilityFilter: string;
  alertSeverity: SiemAlertSeverity;
  category: string;
  thresholdCount: number;
  windowSeconds: number;
  cooldownSeconds: number;
  groupBy: SyslogRuleGroupBy;
  escalateToThreatHistory: boolean;
  enabled: boolean;
  hitCount: number;
  lastTriggeredAt: string | null;
  createdAt: string;
}

interface SyslogAlertRecord {
  id: string;
  createdAt: string;
  createdAtMs: number;
  ruleId: string;
  ruleName: string;
  category: string;
  alertSeverity: SiemAlertSeverity;
  groupBy: SyslogRuleGroupBy;
  groupKey: string;
  sourceIp: string;
  hostname: string;
  appName: string;
  matchCount: number;
  thresholdCount: number;
  windowSeconds: number;
  status: SyslogAlertStatus;
  acknowledgedAt: string | null;
  summary: string;
  sampleMessage: string;
  eventIds: number[];
}

interface ThresholdProgressRecord {
  key: string;
  ruleId: string;
  ruleName: string;
  category: string;
  alertSeverity: SiemAlertSeverity;
  groupBy: SyslogRuleGroupBy;
  groupKey: string;
  currentCount: number;
  thresholdCount: number;
  windowSeconds: number;
  remainingSeconds: number;
  lastEventAt: string;
  sampleHostname: string;
}

interface SyslogCollectorStatus {
  bindHost: string;
  udpPort: number;
  tcpPort: number;
  udpRunning: boolean;
  tcpRunning: boolean;
  udpError: string | null;
  tcpError: string | null;
  startedAt: string | null;
  activeTcpClients: number;
  ingestTokenConfigured: boolean;
  httpIngestAuthEnabled?: boolean;
  totalStoredEvents: number;
  totalAlertsTriggered: number;
  openAlertsCount: number;
  openCorrelationsCount?: number;
  totalCorrelationsCount?: number;
  activeRulesCount: number;
  activeParsersCount?: number;
  totalParsersCount?: number;
  activeThresholdTrackersCount: number;
  eventsLastMinute: number;
  eventsPerSecond: number;
  uniqueSourcesCount: number;
  activeWebhookChannelsCount?: number;
  totalWebhookChannelsCount?: number;
  silentDevicesCount?: number;
  monitoredDevicesCount?: number;
  iocMatchesCount?: number;
  savedQueriesCount?: number;
  dbPath: string;
}

interface SyslogAnalytics {
  bySeverity: Array<{ severity: number; name: string; count: number }>;
  byFacility: Array<{ facility: string; count: number }>;
  byProtocol: Array<{ protocol: string; count: number }>;
  byDeviceType?: Array<{ deviceType: string; count: number }>;
  topSources: Array<{
    hostname: string;
    sourceIp: string;
    protocol: string;
    vendor?: string;
    deviceType?: string;
    eventCount: number;
    alertCount: number;
    lastSeen: string;
  }>;
}

interface SyslogSiemViewProps {
  onPivotTool?: (tool: string, target: string) => void;
}

type ActiveSubTab = 'logs' | 'correlations' | 'alerts' | 'rules' | 'parsers' | 'response' | 'sources' | 'setup';

const DEVICE_TYPE_META: Record<string, { label: string; badgeClass: string }> = {
  firewall: { label: 'Firewall', badgeClass: 'bg-orange-500/15 text-orange-300 border-orange-500/35' },
  router: { label: 'Router', badgeClass: 'bg-sky-500/15 text-sky-300 border-sky-500/35' },
  switch: { label: 'Switch', badgeClass: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35' },
  ids_waf: { label: 'IDS / WAF', badgeClass: 'bg-rose-500/15 text-rose-300 border-rose-500/35' },
  server: { label: 'Server', badgeClass: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35' },
  container: { label: 'Container', badgeClass: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/35' },
  unknown: { label: 'Generic', badgeClass: 'bg-slate-800 text-slate-300 border-slate-700' },
};

const ACTION_BADGE_MAP: Record<string, string> = {
  deny: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
  drop: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
  block: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
  alert: 'bg-orange-500/15 text-orange-300 border-orange-500/35',
  privesc: 'bg-rose-500/25 text-rose-200 border-rose-500/50',
  auth_fail: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  config_change: 'bg-fuchsia-500/15 text-fuchsia-300 border-fuchsia-500/35',
  allow: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
  auth_ok: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
  other: 'bg-slate-800 text-slate-400 border-slate-700',
};

const CORRELATION_SCENARIOS = [
  {
    id: 'fw-to-ssh-chain' as const,
    label: 'Cisco ASA + SSH Chain',
    desc: 'Cisco ASA Deny → Linux bastion sshd auth failures (same IP)',
    severity: 'Critical' as const,
  },
  {
    id: 'multi-fw-sweep' as const,
    label: 'Multi-Firewall Sweep',
    desc: 'FortiGate + MikroTik + pfSense drops across 5 dst ports',
    severity: 'High' as const,
  },
  {
    id: 'perimeter-to-privesc' as const,
    label: 'PAN-OS → Sudo PrivEsc',
    desc: 'Palo Alto THREAT alert → internal Linux sudoers escalation',
    severity: 'Critical' as const,
  },
  {
    id: 'router-config-tamper' as const,
    label: 'Cisco IOS Config Tamper',
    desc: 'Router SSH auth failures → %SYS-5-CONFIG_I modification',
    severity: 'Critical' as const,
  },
];

const SEVERITY_BADGE_MAP: Record<number, { label: string; className: string; barColor: string }> = {
  0: { label: '0 EMERG', className: 'bg-rose-500/20 text-rose-300 border-rose-500/40', barColor: 'bg-rose-500' },
  1: { label: '1 ALERT', className: 'bg-rose-500/20 text-rose-300 border-rose-500/40', barColor: 'bg-rose-500' },
  2: { label: '2 CRIT', className: 'bg-red-500/20 text-red-300 border-red-500/40', barColor: 'bg-red-500' },
  3: { label: '3 ERR', className: 'bg-orange-500/20 text-orange-300 border-orange-500/40', barColor: 'bg-orange-500' },
  4: { label: '4 WARN', className: 'bg-amber-500/20 text-amber-300 border-amber-500/40', barColor: 'bg-amber-500' },
  5: { label: '5 NOTICE', className: 'bg-sky-500/20 text-sky-300 border-sky-500/40', barColor: 'bg-sky-500' },
  6: { label: '6 INFO', className: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35', barColor: 'bg-emerald-500' },
  7: { label: '7 DEBUG', className: 'bg-slate-700/60 text-slate-300 border-slate-600/50', barColor: 'bg-slate-500' },
};

const ALERT_BADGE_MAP: Record<string, string> = {
  Critical: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
  High: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
  Medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  Low: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
};

const GROUP_BY_LABELS: Record<SyslogRuleGroupBy, string> = {
  extracted_ip: 'Extracted Attacker IP',
  source_ip: 'Forwarder Source IP',
  hostname: 'Target Hostname',
  global: 'Global (All Sources)',
};

const FACILITIES_LIST = [
  'kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'authpriv', 'cron',
  'audit', 'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7',
];

const TEST_PRESETS = [
  {
    id: 'sudo-privesc',
    label: 'Sudo Privilege Escalation (RFC 5424)',
    protocol: 'UDP' as const,
    buildPacket: () =>
      `<81>1 ${new Date().toISOString()} app-prod-01 sudo 4821 PRIVESC - www-data : user not in sudoers ; TTY=pts/0 ; PWD=/opt/app ; USER=root ; COMMAND=/bin/sh (src=10.24.8.41)`,
  },
  {
    id: 'ssh-failed',
    label: 'SSH Failed Password (RFC 3164)',
    protocol: 'UDP' as const,
    buildPacket: () =>
      `<38>Dec 17 14:22:09 bastion-gw-01 sshd[19284]: Failed password for invalid user admin from 198.51.100.77 port 52914 ssh2`,
  },
  {
    id: 'waf-sqli',
    label: 'NGINX / WAF SQL Injection (TCP)',
    protocol: 'TCP' as const,
    buildPacket: () =>
      `<131>1 ${new Date().toISOString()} edge-waf-01 nginx 9012 WAF-SQLI - ModSecurity: Access denied with code 403. Matched "UNION SELECT" payload from 203.0.113.45 on /api/v1/users?id=1`,
  },
  {
    id: 'docker-oom',
    label: 'Docker Container OOM-Kill (TCP)',
    protocol: 'TCP' as const,
    buildPacket: () =>
      `<27>1 ${new Date().toISOString()} docker-node-03 dockerd 1104 OOM - container died unexpectedly (oom-kill) service=payments-worker host=10.10.4.18`,
  },
  {
    id: 'firewall-drop',
    label: 'UFW Firewall Drop (HTTP)',
    protocol: 'HTTP' as const,
    buildPacket: () =>
      `<12>Dec 17 14:24:11 fw-core-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.88 DST=10.0.1.15 PROTO=TCP SPT=49822 DPT=445`,
  },
];

const BURST_SCENARIOS = [
  {
    id: 'ssh-bruteforce' as const,
    label: 'SSH Brute-Force (5x UDP)',
    desc: 'Fires 5 failed sshd logins from 1 attacker IP',
    severity: 'High' as const,
  },
  {
    id: 'sudo-privesc' as const,
    label: 'Sudoers PrivEsc (1x UDP)',
    desc: 'Immediate unauthorized sudoers violation',
    severity: 'Critical' as const,
  },
  {
    id: 'sudo-burst' as const,
    label: 'Sudo Auth Burst (3x TCP)',
    desc: 'Triggers 3x sudo PAM failures on a host',
    severity: 'Critical' as const,
  },
  {
    id: 'web-bruteforce' as const,
    label: 'Web/VPN Brute-Force (5x TCP)',
    desc: 'Fires 5x 401 login failures from 1 IP',
    severity: 'High' as const,
  },
];

const RULE_TEMPLATES = [
  {
    label: 'SSH Brute-Force (5x / 60s)',
    values: {
      name: 'SSH Brute-Force Threshold',
      description: 'Alert when 5+ SSH authentication failures come from the same IP in 60 seconds.',
      pattern: '(failed password|invalid user|authentication failure|too many authentication failures)',
      isRegex: true,
      minSeverity: 7,
      facilityFilter: '',
      alertSeverity: 'High' as SiemAlertSeverity,
      category: 'Brute Force / Credential Access',
      thresholdCount: 5,
      windowSeconds: 60,
      cooldownSeconds: 30,
      groupBy: 'extracted_ip' as SyslogRuleGroupBy,
      escalateToThreatHistory: true,
    },
  },
  {
    label: 'Sudo / Root PrivEsc (1x Instant)',
    values: {
      name: 'Unauthorized Sudo / SUID Privilege Escalation',
      description: 'Immediate critical alert on sudoers violations, root shell launches, or SUID modifications.',
      pattern: '(user not in sudoers|usermod.*sudo|visudo|chmod\\s+[u+s47]|session opened for user root)',
      isRegex: true,
      minSeverity: 7,
      facilityFilter: '',
      alertSeverity: 'Critical' as SiemAlertSeverity,
      category: 'Privilege Escalation',
      thresholdCount: 1,
      windowSeconds: 60,
      cooldownSeconds: 15,
      groupBy: 'hostname' as SyslogRuleGroupBy,
      escalateToThreatHistory: true,
    },
  },
  {
    label: 'Database / LDAP Auth Spray (6x / 120s)',
    values: {
      name: 'Database / Directory Password Spray',
      description: 'Flags repeated PostgreSQL, MySQL, or LDAP authentication errors from a single source.',
      pattern: '(password authentication failed|access denied for user|ldap.*invalid credentials|bind failed)',
      isRegex: true,
      minSeverity: 7,
      facilityFilter: '',
      alertSeverity: 'High' as SiemAlertSeverity,
      category: 'Brute Force / Credential Access',
      thresholdCount: 6,
      windowSeconds: 120,
      cooldownSeconds: 45,
      groupBy: 'extracted_ip' as SyslogRuleGroupBy,
      escalateToThreatHistory: true,
    },
  },
];

function escapeCsvCell(value: unknown): string {
  const str = String(value ?? '');
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  return `"${safe.replace(/"/g, '""')}"`;
}

export default function SyslogSiemView({ onPivotTool }: SyslogSiemViewProps) {
  const { addToast } = useToast();
  const { authFetch } = useSocAuth();
  const [subTab, setSubTab] = useState<ActiveSubTab>('logs');
  const [exportingExecPdf, setExportingExecPdf] = useState(false);
  const [promotingCaseId, setPromotingCaseId] = useState<string | null>(null);

  const [status, setStatus] = useState<SyslogCollectorStatus | null>(null);
  const [udpPortInput, setUdpPortInput] = useState('1514');
  const [tcpPortInput, setTcpPortInput] = useState('1514');
  const [listenerBusy, setListenerBusy] = useState(false);
  const [authToggleBusy, setAuthToggleBusy] = useState(false);

  const [events, setEvents] = useState<SyslogEventRecord[]>([]);
  const [totalEvents, setTotalEvents] = useState(0);
  const [analytics, setAnalytics] = useState<SyslogAnalytics>({
    bySeverity: [],
    byFacility: [],
    byProtocol: [],
    topSources: [],
  });
  const [loadingEvents, setLoadingEvents] = useState(true);
  const [expandedEventId, setExpandedEventId] = useState<number | null>(null);

  const [alerts, setAlerts] = useState<SyslogAlertRecord[]>([]);
  const [alertCounts, setAlertCounts] = useState({ open: 0, acknowledged: 0, resolved: 0, total: 0 });
  const [activeTrackers, setActiveTrackers] = useState<ThresholdProgressRecord[]>([]);
  const [alertStatusFilter, setAlertStatusFilter] = useState<string>('all');
  const [alertCategoryFilter, setAlertCategoryFilter] = useState<string>('all');
  const [alertSeverityFilter, setAlertSeverityFilter] = useState<string>('all');
  const [loadingAlerts, setLoadingAlerts] = useState(false);
  const [runningBurst, setRunningBurst] = useState<string | null>(null);

  const [correlations, setCorrelations] = useState<SyslogCorrelationRecord[]>([]);
  const [correlationCounts, setCorrelationCounts] = useState({ open: 0, investigating: 0, resolved: 0, total: 0 });
  const [playbooks, setPlaybooks] = useState<CorrelationPlaybookDef[]>([]);
  const [correlationStatusFilter, setCorrelationStatusFilter] = useState<string>('all');
  const [correlationSeverityFilter, setCorrelationSeverityFilter] = useState<string>('all');
  const [correlationPlaybookFilter, setCorrelationPlaybookFilter] = useState<string>('all');
  const [expandedCorrelationId, setExpandedCorrelationId] = useState<string | null>(null);
  const [loadingCorrelations, setLoadingCorrelations] = useState(false);
  const [runningCorrelation, setRunningCorrelation] = useState<string | null>(null);
  const [confirmClearCorrelations, setConfirmClearCorrelations] = useState(false);

  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [facilityFilter, setFacilityFilter] = useState<string>('all');
  const [protocolFilter, setProtocolFilter] = useState<string>('all');
  const [deviceTypeFilter, setDeviceTypeFilter] = useState<string>('all');
  const [hostFilter, setHostFilter] = useState<string>('');
  const [alertsOnly, setAlertsOnly] = useState(false);
  const [iocOnly, setIocOnly] = useState(false);

  const [savedQueries, setSavedQueries] = useState<SavedLogQueryRecord[]>([]);
  const [showSaveQueryBox, setShowSaveQueryBox] = useState(false);
  const [saveQueryName, setSaveQueryName] = useState('');
  const [blockTarget, setBlockTarget] = useState<{ ip: string; reason?: string } | null>(null);

  const [liveStreamEnabled, setLiveStreamEnabled] = useState(true);
  const [sseConnected, setSseConnected] = useState(false);

  const [showTestSender, setShowTestSender] = useState(false);
  const [testPresetId, setTestPresetId] = useState(TEST_PRESETS[0].id);
  const [testProtocol, setTestProtocol] = useState<'UDP' | 'TCP' | 'HTTP'>('UDP');
  const [testPacketText, setTestPacketText] = useState(TEST_PRESETS[0].buildPacket());
  const [sendingTest, setSendingTest] = useState(false);

  const [rules, setRules] = useState<SyslogDetectionRule[]>([]);
  const [loadingRules, setLoadingRules] = useState(false);
  const [customParsers, setCustomParsers] = useState<SyslogCustomParser[]>([]);
  const [grokPatterns, setGrokPatterns] = useState<GrokTokenDefinition[]>([]);
  const [parserTemplates, setParserTemplates] = useState<CustomParserTemplate[]>([]);
  const [loadingParsers, setLoadingParsers] = useState(false);
  const [parserSandboxSampleLog, setParserSandboxSampleLog] = useState<string | null>(null);
  const [showNewRuleForm, setShowNewRuleForm] = useState(false);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [editDraft, setEditDraft] = useState<{
    name: string;
    description: string;
    pattern: string;
    isRegex: boolean;
    minSeverity: number;
    facilityFilter: string;
    alertSeverity: SiemAlertSeverity;
    category: string;
    thresholdCount: number;
    windowSeconds: number;
    cooldownSeconds: number;
    groupBy: SyslogRuleGroupBy;
    escalateToThreatHistory: boolean;
  } | null>(null);
  const [savingEdit, setSavingEdit] = useState(false);

  const [newRule, setNewRule] = useState({
    name: '',
    description: '',
    pattern: '',
    isRegex: true,
    minSeverity: 7,
    facilityFilter: '',
    alertSeverity: 'High' as SiemAlertSeverity,
    category: 'Brute Force / Credential Access',
    thresholdCount: 5,
    windowSeconds: 60,
    cooldownSeconds: 30,
    groupBy: 'extracted_ip' as SyslogRuleGroupBy,
    escalateToThreatHistory: true,
  });
  const [savingRule, setSavingRule] = useState(false);

  const [copiedSnippet, setCopiedSnippet] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const [confirmClearAlerts, setConfirmClearAlerts] = useState(false);

  const filtersRef = useRef({
    searchQuery,
    severityFilter,
    facilityFilter,
    protocolFilter,
    deviceTypeFilter,
    hostFilter,
    alertsOnly,
    iocOnly,
    liveStreamEnabled,
  });

  useEffect(() => {
    filtersRef.current = {
      searchQuery,
      severityFilter,
      facilityFilter,
      protocolFilter,
      deviceTypeFilter,
      hostFilter,
      alertsOnly,
      iocOnly,
      liveStreamEnabled,
    };
  }, [
    searchQuery,
    severityFilter,
    facilityFilter,
    protocolFilter,
    deviceTypeFilter,
    hostFilter,
    alertsOnly,
    iocOnly,
    liveStreamEnabled,
  ]);

  const fetchStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/siem/syslog/status');
      if (!res.ok) return;
      const data: SyslogCollectorStatus = await res.json();
      setStatus(data);
      setUdpPortInput(String(data.udpPort));
      setTcpPortInput(String(data.tcpPort));
    } catch {}
  }, []);

  const fetchEvents = useCallback(async (silent = false) => {
    if (!silent) setLoadingEvents(true);
    try {
      const qs = new URLSearchParams();
      qs.set('limit', '200');
      if (searchQuery.trim()) qs.set('search', searchQuery.trim());
      if (severityFilter !== 'all') {
        if (severityFilter === 'crit_and_above') {
          qs.set('maxSeverity', '2');
        } else if (severityFilter === 'warn_and_above') {
          qs.set('maxSeverity', '4');
        } else {
          qs.set('severity', severityFilter);
        }
      }
      if (facilityFilter !== 'all') qs.set('facility', facilityFilter);
      if (protocolFilter !== 'all') qs.set('protocol', protocolFilter);
      if (deviceTypeFilter !== 'all') qs.set('deviceType', deviceTypeFilter);
      if (hostFilter.trim()) qs.set('sourceHost', hostFilter.trim());
      if (alertsOnly) qs.set('alertsOnly', 'true');
      if (iocOnly) qs.set('iocOnly', 'true');

      const res = await fetch(`/api/siem/syslog/events?${qs.toString()}`);
      if (!res.ok) return;
      const data = await res.json();
      setEvents(Array.isArray(data.events) ? data.events : []);
      setTotalEvents(Number(data.total) || 0);
      if (data.analytics) setAnalytics(data.analytics);
    } catch {
    } finally {
      if (!silent) setLoadingEvents(false);
    }
  }, [searchQuery, severityFilter, facilityFilter, protocolFilter, deviceTypeFilter, hostFilter, alertsOnly, iocOnly]);

  const fetchCorrelations = useCallback(async (silent = false) => {
    if (!silent) setLoadingCorrelations(true);
    try {
      const qs = new URLSearchParams();
      qs.set('limit', '100');
      if (correlationStatusFilter !== 'all') qs.set('status', correlationStatusFilter);
      if (correlationSeverityFilter !== 'all') qs.set('severity', correlationSeverityFilter);
      if (correlationPlaybookFilter !== 'all') qs.set('playbookId', correlationPlaybookFilter);

      const res = await fetch(`/api/siem/syslog/correlations?${qs.toString()}`);
      if (!res.ok) return;
      const data = await res.json();
      setCorrelations(Array.isArray(data.correlations) ? data.correlations : []);
      if (data.counts) setCorrelationCounts(data.counts);
      if (Array.isArray(data.playbooks)) setPlaybooks(data.playbooks);
    } catch {
    } finally {
      if (!silent) setLoadingCorrelations(false);
    }
  }, [correlationStatusFilter, correlationSeverityFilter, correlationPlaybookFilter]);

  const fetchAlerts = useCallback(async (silent = false) => {
    if (!silent) setLoadingAlerts(true);
    try {
      const qs = new URLSearchParams();
      qs.set('limit', '150');
      if (alertStatusFilter !== 'all') qs.set('status', alertStatusFilter);
      if (alertSeverityFilter !== 'all') qs.set('severity', alertSeverityFilter);
      if (alertCategoryFilter !== 'all') qs.set('category', alertCategoryFilter);

      const res = await fetch(`/api/siem/syslog/alerts?${qs.toString()}`);
      if (!res.ok) return;
      const data = await res.json();
      setAlerts(Array.isArray(data.alerts) ? data.alerts : []);
      if (data.counts) setAlertCounts(data.counts);
      if (Array.isArray(data.activeTrackers)) setActiveTrackers(data.activeTrackers);
    } catch {
    } finally {
      if (!silent) setLoadingAlerts(false);
    }
  }, [alertStatusFilter, alertSeverityFilter, alertCategoryFilter]);

  const fetchRules = useCallback(async () => {
    setLoadingRules(true);
    try {
      const res = await fetch('/api/siem/syslog/rules');
      if (!res.ok) return;
      const data = await res.json();
      setRules(Array.isArray(data.rules) ? data.rules : []);
      if (Array.isArray(data.activeTrackers)) setActiveTrackers(data.activeTrackers);
    } catch {
    } finally {
      setLoadingRules(false);
    }
  }, []);

  const fetchParsers = useCallback(async () => {
    setLoadingParsers(true);
    try {
      const res = await fetch('/api/siem/syslog/parsers');
      if (!res.ok) return;
      const data = await res.json();
      setCustomParsers(Array.isArray(data.parsers) ? data.parsers : []);
      if (Array.isArray(data.grokPatterns)) setGrokPatterns(data.grokPatterns);
      if (Array.isArray(data.templates)) setParserTemplates(data.templates);
    } catch {
    } finally {
      setLoadingParsers(false);
    }
  }, []);

  const fetchSavedQueries = useCallback(async () => {
    try {
      const res = await fetch('/api/siem/syslog/queries');
      if (!res.ok) return;
      const data = await res.json();
      if (Array.isArray(data.queries)) setSavedQueries(data.queries);
    } catch {}
  }, []);

  const handleApplySavedQuery = (q: SavedLogQueryRecord) => {
    setSearchQuery(q.filters.search || '');
    setSeverityFilter(q.filters.severity || 'all');
    setFacilityFilter(q.filters.facility || 'all');
    setProtocolFilter(q.filters.protocol || 'all');
    setDeviceTypeFilter(q.filters.deviceType || 'all');
    setHostFilter(q.filters.host || '');
    setAlertsOnly(Boolean(q.filters.alertsOnly));
    setIocOnly(Boolean(q.filters.iocOnly));
    addToast(`Applied saved query "${q.name}".`, 'info');
  };

  const handleSaveCurrentQuery = async () => {
    if (!saveQueryName.trim()) {
      addToast('Enter a name for the saved query.', 'error');
      return;
    }
    try {
      const res = await fetch('/api/siem/syslog/queries', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: saveQueryName.trim(),
          filters: {
            search: searchQuery,
            severity: severityFilter,
            facility: facilityFilter,
            protocol: protocolFilter,
            deviceType: deviceTypeFilter,
            host: hostFilter,
            alertsOnly,
            iocOnly,
          },
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to save query.', 'error');
        return;
      }
      if (Array.isArray(data.queries)) setSavedQueries(data.queries);
      setSaveQueryName('');
      setShowSaveQueryBox(false);
      addToast(`Saved query "${data.query.name}".`, 'success');
    } catch {
      addToast('Network error saving log query.', 'error');
    }
  };

  const handleDeleteSavedQuery = async (id: string, name: string) => {
    try {
      const res = await fetch(`/api/siem/syslog/queries/${encodeURIComponent(id)}`, { method: 'DELETE' });
      const data = await res.json();
      if (res.ok && Array.isArray(data.queries)) {
        setSavedQueries(data.queries);
        addToast(`Deleted saved query "${name}".`, 'info');
      }
    } catch {
      addToast('Failed to delete saved query.', 'error');
    }
  };

  useEffect(() => {
    fetchStatus();
    fetchRules();
    fetchParsers();
    fetchSavedQueries();
  }, [fetchStatus, fetchRules, fetchParsers, fetchSavedQueries]);

  useEffect(() => {
    fetchEvents();
  }, [fetchEvents]);

  useEffect(() => {
    fetchAlerts();
  }, [fetchAlerts]);

  useEffect(() => {
    fetchCorrelations();
  }, [fetchCorrelations]);

  useEffect(() => {
    const es = new EventSource('/api/siem/syslog/stream');

    es.addEventListener('connected', (evt) => {
      setSseConnected(true);
      try {
        const parsed = JSON.parse((evt as MessageEvent).data);
        setStatus(parsed);
      } catch {}
    });

    es.addEventListener('syslog-event', (evt) => {
      const f = filtersRef.current;
      if (!f.liveStreamEnabled) return;
      try {
        const record: SyslogEventRecord = JSON.parse((evt as MessageEvent).data);

        if (f.alertsOnly && !record.alertSeverity) return;
        if (f.iocOnly && !record.iocMatch) return;
        if (f.protocolFilter !== 'all' && record.protocol !== f.protocolFilter) return;
        if (f.facilityFilter !== 'all' && record.facilityName !== f.facilityFilter) return;
        if (f.deviceTypeFilter !== 'all' && (record.deviceType || 'unknown') !== f.deviceTypeFilter) return;
        if (f.hostFilter.trim() && record.hostname !== f.hostFilter.trim() && record.sourceIp !== f.hostFilter.trim()) {
          return;
        }
        if (f.severityFilter !== 'all') {
          if (f.severityFilter === 'crit_and_above' && record.severity > 2) return;
          else if (f.severityFilter === 'warn_and_above' && record.severity > 4) return;
          else if (
            f.severityFilter !== 'crit_and_above' &&
            f.severityFilter !== 'warn_and_above' &&
            record.severity !== Number(f.severityFilter)
          ) {
            return;
          }
        }
        if (f.searchQuery.trim()) {
          const needle = f.searchQuery.trim().toLowerCase();
          const hay = `${record.message} ${record.hostname} ${record.appName} ${record.sourceIp} ${record.vendor || ''} ${record.srcIp || ''} ${record.dstIp || ''} ${record.matchedRuleName || ''}`.toLowerCase();
          if (!hay.includes(needle)) return;
        }

        setEvents((prev) => {
          if (prev.some((e) => e.id === record.id)) return prev;
          return [record, ...prev].slice(0, 250);
        });
        setTotalEvents((prev) => prev + 1);
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                totalStoredEvents: prev.totalStoredEvents + 1,
                eventsLastMinute: prev.eventsLastMinute + 1,
              }
            : prev
        );
      } catch {}
    });

    es.addEventListener('threshold-progress', (evt) => {
      try {
        const progress: ThresholdProgressRecord = JSON.parse((evt as MessageEvent).data);
        setActiveTrackers((prev) => {
          const filtered = prev.filter((t) => t.key !== progress.key);
          return [progress, ...filtered].slice(0, 30);
        });
      } catch {}
    });

    es.addEventListener('syslog-alert', (evt) => {
      try {
        const payload = JSON.parse((evt as MessageEvent).data);
        const alertRec: SyslogAlertRecord | undefined = payload?.alert;
        if (payload?.rule?.id) {
          setRules((prev) =>
            prev.map((r) =>
              r.id === payload.rule.id
                ? { ...r, hitCount: payload.rule.hitCount, lastTriggeredAt: payload.rule.lastTriggeredAt }
                : r
            )
          );
        }
        if (alertRec) {
          setActiveTrackers((prev) =>
            prev.filter((t) => !(t.ruleId === alertRec.ruleId && t.groupKey === alertRec.groupKey))
          );
          setAlerts((prev) => {
            if (prev.some((a) => a.id === alertRec.id)) return prev;
            return [alertRec, ...prev].slice(0, 200);
          });
          setAlertCounts((prev) => ({
            ...prev,
            open: prev.open + 1,
            total: prev.total + 1,
          }));
          setStatus((prev) =>
            prev
              ? {
                  ...prev,
                  totalAlertsTriggered: prev.totalAlertsTriggered + 1,
                  openAlertsCount: prev.openAlertsCount + 1,
                }
              : prev
          );
          addToast(
            `SIEM ${alertRec.alertSeverity.toUpperCase()} Alert: ${alertRec.ruleName} (${alertRec.matchCount}/${alertRec.thresholdCount} in ${alertRec.windowSeconds}s · ${alertRec.groupKey})`,
            alertRec.alertSeverity === 'Critical' || alertRec.alertSeverity === 'High' ? 'error' : 'info'
          );
        }
      } catch {}
    });

    es.addEventListener('syslog-correlation', (evt) => {
      try {
        const corr: SyslogCorrelationRecord = JSON.parse((evt as MessageEvent).data);
        setCorrelations((prev) => {
          if (prev.some((c) => c.id === corr.id)) return prev;
          return [corr, ...prev].slice(0, 150);
        });
        setCorrelationCounts((prev) => ({
          ...prev,
          open: prev.open + 1,
          total: prev.total + 1,
        }));
        setPlaybooks((prev) =>
          prev.map((pb) => (pb.id === corr.playbookId ? { ...pb, hitCount: pb.hitCount + 1 } : pb))
        );
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                openCorrelationsCount: (prev.openCorrelationsCount ?? 0) + 1,
                totalCorrelationsCount: (prev.totalCorrelationsCount ?? 0) + 1,
              }
            : prev
        );
        addToast(
          `Correlated Incident (${corr.severity.toUpperCase()}): ${corr.playbookName} · ${corr.entityKey}`,
          corr.severity === 'Critical' || corr.severity === 'High' ? 'error' : 'info'
        );
      } catch {}
    });

    es.onerror = () => {
      setSseConnected(false);
    };

    const statusPoll = setInterval(() => {
      fetchStatus();
      fetchAlerts(true);
      fetchCorrelations(true);
    }, 15000);

    return () => {
      clearInterval(statusPoll);
      es.close();
      setSseConnected(false);
    };
  }, [fetchStatus, fetchAlerts, fetchCorrelations, addToast]);

  const handleListenerAction = async (action: 'restart' | 'stop') => {
    setListenerBusy(true);
    try {
      const payload =
        action === 'stop'
          ? { action: 'stop' }
          : {
              action: 'restart',
              udpPort: Number(udpPortInput) || 1514,
              tcpPort: Number(tcpPortInput) || 1514,
            };
      const res = await fetch('/api/siem/syslog/listener', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to update collector state.', 'error');
        return;
      }
      setStatus(data);
      addToast(
        action === 'stop'
          ? 'Syslog UDP/TCP receivers stopped.'
          : `Syslog collector listening on UDP:${data.udpPort} & TCP:${data.tcpPort}.`,
        'success'
      );
    } catch {
      addToast('Network error while updating syslog collector.', 'error');
    } finally {
      setListenerBusy(false);
    }
  };

  const handleToggleHttpIngestAuth = async (nextEnabled: boolean) => {
    setAuthToggleBusy(true);
    try {
      const res = await authFetch('/api/siem/syslog/ingest-auth', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: nextEnabled }),
      });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to update HTTP ingest authentication setting.', 'error');
        return;
      }
      setStatus(data);
      if (nextEnabled) {
        addToast(
          data.ingestTokenConfigured
            ? 'HTTP Ingest Auth enabled: Bearer token is now required.'
            : 'HTTP Ingest Auth enabled. Set SYSLOG_INGEST_TOKEN in server environment to accept authenticated requests.',
          data.ingestTokenConfigured ? 'success' : 'info'
        );
      } else {
        addToast('HTTP Ingest Auth disabled: any device can forward syslog data without authentication.', 'success');
      }
    } catch {
      addToast('Network error while updating HTTP ingest authentication setting.', 'error');
    } finally {
      setAuthToggleBusy(false);
    }
  };

  const handleSendTestPacket = async () => {
    if (!testPacketText.trim()) return;
    setSendingTest(true);
    try {
      const res = await fetch('/api/siem/syslog/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          protocol: testProtocol,
          rawPacket: testPacketText.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to transmit test syslog packet.', 'error');
        return;
      }
      addToast(`Transmitted real ${data.protocol} syslog frame to port ${data.targetPort}.`, 'success');
      setTimeout(() => {
        fetchEvents(true);
        fetchAlerts(true);
        fetchStatus();
        fetchRules();
      }, 250);
    } catch {
      addToast('Error transmitting test syslog frame.', 'error');
    } finally {
      setSendingTest(false);
    }
  };

  const handleSimulateBurst = async (scenario: 'ssh-bruteforce' | 'sudo-privesc' | 'sudo-burst' | 'web-bruteforce') => {
    setRunningBurst(scenario);
    try {
      const res = await fetch('/api/siem/syslog/simulate-burst', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario }),
      });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to run threshold trigger test.', 'error');
        return;
      }
      addToast(
        `Sent ${data.packetsSent} real ${data.protocol} packets for ${data.targetHost} (src ${data.attackerIp}).`,
        'info'
      );
      setTimeout(() => {
        fetchEvents(true);
        fetchAlerts(true);
        fetchStatus();
        fetchRules();
      }, 350);
    } catch {
      addToast('Network error triggering test burst.', 'error');
    } finally {
      setRunningBurst(null);
    }
  };

  const handleSimulateCorrelation = async (
    scenario: 'fw-to-ssh-chain' | 'multi-fw-sweep' | 'perimeter-to-privesc' | 'router-config-tamper'
  ) => {
    setRunningCorrelation(scenario);
    try {
      const res = await fetch('/api/siem/syslog/simulate-correlation', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario }),
      });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to run multi-device correlation test.', 'error');
        return;
      }
      addToast(
        `Sent ${data.packetsSent} multi-device syslog packets across ${data.devicesInvolved.join(', ')} (entity: ${data.entityKey}).`,
        'info'
      );
      setTimeout(() => {
        fetchCorrelations(true);
        fetchEvents(true);
        fetchAlerts(true);
        fetchStatus();
      }, 400);
    } catch {
      addToast('Network error triggering multi-device correlation chain.', 'error');
    } finally {
      setRunningCorrelation(null);
    }
  };

  const handleUpdateCorrelationStatus = async (corrId: string, nextStatus: SyslogCorrelationStatus) => {
    try {
      const res = await fetch(`/api/siem/syslog/correlations/${encodeURIComponent(corrId)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: nextStatus }),
      });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to update correlated incident.', 'error');
        return;
      }
      setCorrelations((prev) => prev.map((c) => (c.id === corrId ? data.correlation : c)));
      if (data.status) setStatus(data.status);
      fetchCorrelations(true);
    } catch {
      addToast('Network error updating correlated incident.', 'error');
    }
  };

  const handleClearCorrelations = async () => {
    if (!confirmClearCorrelations) {
      setConfirmClearCorrelations(true);
      setTimeout(() => setConfirmClearCorrelations(false), 4000);
      return;
    }
    setConfirmClearCorrelations(false);
    try {
      const res = await fetch('/api/siem/syslog/correlations', { method: 'DELETE' });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to clear correlated incidents.', 'error');
        return;
      }
      setCorrelations([]);
      setCorrelationCounts({ open: 0, investigating: 0, resolved: 0, total: 0 });
      if (data.status) setStatus(data.status);
      fetchCorrelations(true);
      addToast(`Cleared ${data.deleted} correlated incident record(s).`, 'success');
    } catch {
      addToast('Error clearing correlated incidents.', 'error');
    }
  };

  const handleUpdateAlertStatus = async (alertId: string, nextStatus: SyslogAlertStatus) => {
    try {
      const res = await fetch(`/api/siem/syslog/alerts/${encodeURIComponent(alertId)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: nextStatus }),
      });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to update alert status.', 'error');
        return;
      }
      setAlerts((prev) => prev.map((a) => (a.id === alertId ? data.alert : a)));
      if (data.status) setStatus(data.status);
      fetchAlerts(true);
    } catch {
      addToast('Network error updating alert.', 'error');
    }
  };

  const handleAcknowledgeAll = async () => {
    try {
      const res = await fetch('/api/siem/syslog/alerts/acknowledge-all', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to acknowledge alerts.', 'error');
        return;
      }
      if (data.status) setStatus(data.status);
      fetchAlerts(true);
      addToast(`Acknowledged ${data.updated} open automated alert(s).`, 'success');
    } catch {
      addToast('Error acknowledging open alerts.', 'error');
    }
  };

  const handleClearAlerts = async () => {
    if (!confirmClearAlerts) {
      setConfirmClearAlerts(true);
      setTimeout(() => setConfirmClearAlerts(false), 4000);
      return;
    }
    setConfirmClearAlerts(false);
    try {
      const res = await fetch('/api/siem/syslog/alerts', { method: 'DELETE' });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to clear alerts.', 'error');
        return;
      }
      setAlerts([]);
      setAlertCounts({ open: 0, acknowledged: 0, resolved: 0, total: 0 });
      if (data.status) setStatus(data.status);
      addToast(`Cleared ${data.deleted} automated alert records.`, 'success');
    } catch {
      addToast('Error clearing automated alerts.', 'error');
    }
  };

  const handleClearEvents = async () => {
    if (!confirmClear) {
      setConfirmClear(true);
      setTimeout(() => setConfirmClear(false), 4000);
      return;
    }
    setConfirmClear(false);
    try {
      const res = await authFetch('/api/siem/syslog/events', { method: 'DELETE' });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to clear syslog events.', 'error');
        return;
      }
      setEvents([]);
      setTotalEvents(0);
      setActiveTrackers([]);
      if (data.status) setStatus(data.status);
      fetchEvents(true);
      addToast(`Cleared ${data.deleted} stored syslog events.`, 'success');
    } catch {
      addToast('Error clearing syslog events.', 'error');
    }
  };

  const handleExportExecutivePdf = async () => {
    if (exportingExecPdf) return;
    setExportingExecPdf(true);
    try {
      const res = await authFetch('/api/siem/syslog/executive-summary');
      const data = (await res.json()) as PdfExecutiveSummaryPayload;
      if (!res.ok) {
        addToast((data as any)?.error || 'Failed to export SIEM Executive PDF.', 'error');
        return;
      }
      exportSiemExecutiveDigestPdf(data);
      addToast('Downloaded SIEM Executive Security Digest PDF.', 'success');
    } catch {
      addToast('Error generating SIEM Executive PDF.', 'error');
    } finally {
      setExportingExecPdf(false);
    }
  };

  const handlePromoteAlertToCase = async (al: SyslogAlertRecord) => {
    if (promotingCaseId) return;
    setPromotingCaseId(al.id);
    try {
      const res = await authFetch('/api/soc/cases', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title: `[SIEM Alert] ${al.ruleName} on ${al.hostname}`,
          description: `${al.summary}\n\nSample Log:\n${al.sampleMessage}\n\nMatched ${al.matchCount} event(s) inside ${al.windowSeconds}s window.`,
          severity: al.alertSeverity,
          mitreTactic: al.category,
          sourceType: 'alert',
          sourceId: al.id,
          sourceIps: al.sourceIp ? [al.sourceIp] : [],
          affectedHosts: al.hostname ? [al.hostname] : [],
          tags: ['siem-alert', al.category.toLowerCase().replace(/\s+/g, '-')],
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        addToast(data?.error || 'Failed to open incident case.', 'error');
        return;
      }
      addToast(`Promoted alert to case ${data.caseRecord?.caseNumber}. Opening SOC Cases...`, 'success');
      if (onPivotTool) onPivotTool('soccases', '');
    } catch {
      addToast('Network error creating incident case.', 'error');
    } finally {
      setPromotingCaseId(null);
    }
  };

  const handlePromoteCorrelationToCase = async (corr: SyslogCorrelationRecord) => {
    if (promotingCaseId) return;
    setPromotingCaseId(corr.id);
    try {
      const isIp = /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+:[0-9a-fA-F:]+$/.test(corr.entityKey);
      const res = await authFetch('/api/soc/cases', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title: `[Correlated Attack] ${corr.playbookName} — ${corr.entityKey}`,
          description: `${corr.stageSummary}\n\nMITRE ATT&CK: ${corr.mitreTactic}\nCorrelated Events: ${corr.eventCount}\nDistinct Hosts: ${corr.distinctHosts.join(', ') || 'None'}\nDistinct Ports: ${corr.distinctPorts.join(', ') || 'None'}`,
          severity: corr.severity,
          mitreTactic: corr.mitreTactic,
          sourceType: 'correlation',
          sourceId: corr.id,
          sourceIps: isIp ? [corr.entityKey] : [],
          affectedHosts: corr.distinctHosts || [],
          tags: ['siem-correlation', corr.playbookId],
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        addToast(data?.error || 'Failed to promote correlated incident.', 'error');
        return;
      }
      addToast(`Created incident case ${data.caseRecord?.caseNumber} from correlated attack.`, 'success');
      if (onPivotTool) onPivotTool('soccases', '');
    } catch {
      addToast('Network error creating incident case.', 'error');
    } finally {
      setPromotingCaseId(null);
    }
  };

  const handleExport = (format: 'json' | 'csv') => {
    if (events.length === 0) {
      addToast('No syslog events to export.', 'info');
      return;
    }
    let content = '';
    let mime = 'application/json';
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);

    if (format === 'json') {
      content = JSON.stringify(events, null, 2);
    } else {
      mime = 'text/csv;charset=utf-8';
      const headers = [
        'ID',
        'ReceivedAt',
        'Protocol',
        'RFC',
        'Severity',
        'Facility',
        'SourceIP',
        'Hostname',
        'AppName',
        'AlertSeverity',
        'MatchedRule',
        'Message',
      ];
      const rows = events.map((e) =>
        [
          e.id,
          e.receivedAt,
          e.protocol,
          e.rfcVersion,
          `${e.severity} (${e.severityName})`,
          e.facilityName,
          e.sourceIp,
          e.hostname,
          e.appName,
          e.alertSeverity || '',
          e.matchedRuleName || '',
          e.message,
        ]
          .map(escapeCsvCell)
          .join(',')
      );
      content = [headers.join(','), ...rows].join('\n');
    }

    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `siem-syslog-export-${stamp}.${format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    addToast(`Exported ${events.length} syslog events as ${format.toUpperCase()}.`, 'success');
  };

  const handleToggleRule = async (rule: SyslogDetectionRule) => {
    try {
      const res = await fetch(`/api/siem/syslog/rules/${encodeURIComponent(rule.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !rule.enabled }),
      });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to update rule.', 'error');
        return;
      }
      setRules((prev) => prev.map((r) => (r.id === rule.id ? data.rule : r)));
      fetchStatus();
    } catch {
      addToast('Network error updating rule.', 'error');
    }
  };

  const startEditingRule = (rule: SyslogDetectionRule) => {
    setEditingRuleId(rule.id);
    setEditDraft({
      name: rule.name,
      description: rule.description,
      pattern: rule.pattern,
      isRegex: rule.isRegex,
      minSeverity: rule.minSeverity,
      facilityFilter: rule.facilityFilter,
      alertSeverity: rule.alertSeverity,
      category: rule.category,
      thresholdCount: rule.thresholdCount,
      windowSeconds: rule.windowSeconds,
      cooldownSeconds: rule.cooldownSeconds,
      groupBy: rule.groupBy,
      escalateToThreatHistory: rule.escalateToThreatHistory,
    });
  };

  const handleSaveRuleEdit = async (ruleId: string) => {
    if (!editDraft) return;
    setSavingEdit(true);
    try {
      const res = await fetch(`/api/siem/syslog/rules/${encodeURIComponent(ruleId)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(editDraft),
      });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to save rule updates.', 'error');
        return;
      }
      setRules((prev) => prev.map((r) => (r.id === ruleId ? data.rule : r)));
      setEditingRuleId(null);
      setEditDraft(null);
      addToast(`Updated threshold trigger for "${data.rule.name}".`, 'success');
    } catch {
      addToast('Network error saving rule updates.', 'error');
    } finally {
      setSavingEdit(false);
    }
  };

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingRule(true);
    try {
      const res = await fetch('/api/siem/syslog/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(newRule),
      });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to create correlation rule.', 'error');
        return;
      }
      setRules((prev) => [...prev, data.rule]);
      setShowNewRuleForm(false);
      setNewRule({
        name: '',
        description: '',
        pattern: '',
        isRegex: true,
        minSeverity: 7,
        facilityFilter: '',
        alertSeverity: 'High',
        category: 'Brute Force / Credential Access',
        thresholdCount: 5,
        windowSeconds: 60,
        cooldownSeconds: 30,
        groupBy: 'extracted_ip',
        escalateToThreatHistory: true,
      });
      fetchStatus();
      addToast(`Created automated SIEM rule "${data.rule.name}".`, 'success');
    } catch {
      addToast('Network error creating rule.', 'error');
    } finally {
      setSavingRule(false);
    }
  };

  const handleDeleteRule = async (ruleId: string, ruleName: string) => {
    try {
      const res = await fetch(`/api/siem/syslog/rules/${encodeURIComponent(ruleId)}`, {
        method: 'DELETE',
      });
      if (!res.ok) {
        addToast('Failed to delete correlation rule.', 'error');
        return;
      }
      setRules((prev) => prev.filter((r) => r.id !== ruleId));
      if (editingRuleId === ruleId) {
        setEditingRuleId(null);
        setEditDraft(null);
      }
      fetchStatus();
      addToast(`Deleted rule "${ruleName}".`, 'info');
    } catch {
      addToast('Error deleting correlation rule.', 'error');
    }
  };

  const copyToClipboard = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedSnippet(key);
      addToast('Configuration copied to clipboard.', 'success');
      setTimeout(() => setCopiedSnippet(null), 2000);
    } catch {
      addToast('Unable to copy automatically — please copy manually.', 'error');
    }
  };

  const activeHostOrigin = typeof window !== 'undefined' ? window.location.origin : 'http://<DOCKER_HOST_IP>:3000';
  const collectorUdpPort = status?.udpPort ?? 1514;
  const collectorTcpPort = status?.tcpPort ?? 1514;

  const dockerSnippets = useMemo(
    () => ({
      compose: `services:
  netsec-siem:
    build: .
    container_name: netsec-siem
    restart: unless-stopped
    ports:
      - "3000:3000"
      - "514:${collectorUdpPort}/udp"
      - "514:${collectorTcpPort}/tcp"
    environment:
      NODE_ENV: production
      SYSLOG_BIND_HOST: "0.0.0.0"
      SYSLOG_UDP_PORT: "${collectorUdpPort}"
      SYSLOG_TCP_PORT: "${collectorTcpPort}"
      SYSLOG_INGEST_TOKEN: "\${SYSLOG_INGEST_TOKEN:-}"
    volumes:
      - netsec_siem_data:/app/data`,
      dockerDriver: `# Forward any on-premise Docker container directly to the SIEM collector:
services:
  my-onprem-api:
    image: nginx:alpine
    logging:
      driver: syslog
      options:
        syslog-address: "tcp://<SIEM_HOST_IP>:514"
        syslog-format: "rfc5424"
        tag: "{{.Name}}/{{.ID}}"`,
      rsyslog: `# /etc/rsyslog.d/90-netsec-siem.conf (Ubuntu / Debian / RHEL / CentOS)
# Forward all local Linux logs over reliable TCP (RFC 5424):
*.* action(
  type="omfwd"
  target="<SIEM_HOST_IP>"
  port="514"
  protocol="tcp"
  template="RSYSLOG_SyslogProtocol23Format"
  queue.type="LinkedList"
  queue.filename="siem_fwd"
  action.resumeRetryCount="-1"
)
# Apply with: sudo systemctl restart rsyslog`,
      syslogNg: `# /etc/syslog-ng/conf.d/netsec-siem.conf (Network Appliances / Linux)
destination d_netsec_siem {
  syslog("<SIEM_HOST_IP>" transport("tcp") port(514));
};
log {
  source(s_src);
  destination(d_netsec_siem);
};`,
      httpCurl: status?.httpIngestAuthEnabled
        ? `# Forward logs via HTTP/JSON (Auth Enabled — Bearer token required):
curl -X POST "${activeHostOrigin}/api/siem/syslog/ingest" \\
  -H "Content-Type: application/json" \\
  -H "Authorization: Bearer \${SYSLOG_INGEST_TOKEN}" \\
  -d '{
    "sourceIp": "10.20.1.44",
    "messages": [
      "<81>1 2026-12-17T18:00:00Z db-prod-01 sudo 2104 - - user not in sudoers ; USER=root",
      "<38>Dec 17 18:00:02 edge-gw-01 sshd[902]: Failed password for root from 198.51.100.12 port 44120 ssh2"
    ]
  }'`
        : `# Forward logs via HTTP/JSON (Auth Disabled — Open ingest for any on-premise device):
curl -X POST "${activeHostOrigin}/api/siem/syslog/ingest" \\
  -H "Content-Type: application/json" \\
  -d '{
    "sourceIp": "10.20.1.44",
    "messages": [
      "<81>1 2026-12-17T18:00:00Z db-prod-01 sudo 2104 - - user not in sudoers ; USER=root",
      "<38>Dec 17 18:00:02 edge-gw-01 sshd[902]: Failed password for root from 198.51.100.12 port 44120 ssh2"
    ]
  }'`,
      ciscoIosAsa: `! Cisco IOS / IOS-XE / NX-OS Router & Switch:
configure terminal
  logging trap informational
  logging source-interface Loopback0
  logging host <SIEM_HOST_IP> transport tcp port 514
  service timestamps log datetime msec localtime show-timezone
end
write memory

! Cisco ASA / FTD Firewall:
configure terminal
  logging enable
  logging timestamp
  logging trap informational
  logging host inside <SIEM_HOST_IP> 6/514
end
write memory`,
      fortigate: `# Fortinet FortiGate (FortiOS CLI):
config log syslogd setting
  set status enable
  set server "<SIEM_HOST_IP>"
  set mode reliable
  set port 514
  set facility local7
  set format default
end
config log syslogd filter
  set severity information
end`,
      paloAlto: `# Palo Alto Networks PAN-OS (Web UI & CLI):
# 1. Device -> Server Profiles -> Syslog -> Add:
#    Name: NetSec-SIEM | Server: <SIEM_HOST_IP> | Transport: TCP | Port: 514 | Format: IETF (RFC 5424)
# 2. Objects -> Log Forwarding -> Attach "NetSec-SIEM" to Traffic, Threat, and System logs
# 3. CLI equivalent:
configure
  set shared log-settings syslog NetSec-SIEM server siem-01 server <SIEM_HOST_IP> transport TCP port 514 format IETF
commit`,
      pfsenseMikrotik: `# pfSense / OPNsense:
# System -> Settings -> Logging / Targets -> Add Destination:
#   Transport: TCP (RFC 5424) | Hostname: <SIEM_HOST_IP> | Port: 514
#   Applications: filterlog, sshd, openvpn, suricata, portalauth

# MikroTik RouterOS (Terminal CLI):
/system logging action
add name=netsec-siem target=remote remote=<SIEM_HOST_IP> remote-port=514 bsd-syslog=yes syslog-facility=local0
/system logging
add topics=firewall,info action=netsec-siem
add topics=system,error,critical,account action=netsec-siem`,
    }),
    [activeHostOrigin, collectorTcpPort, collectorUdpPort, status?.httpIngestAuthEnabled]
  );

  const maxSeverityCount = useMemo(
    () => Math.max(1, ...analytics.bySeverity.map((s) => s.count)),
    [analytics.bySeverity]
  );
  const maxFacilityCount = useMemo(
    () => Math.max(1, ...analytics.byFacility.map((f) => f.count)),
    [analytics.byFacility]
  );

  const isHealthy = Boolean(status?.udpRunning && status?.tcpRunning);
  const openAlertsCount = status?.openAlertsCount ?? alertCounts.open;
  const openCorrelationsCount = status?.openCorrelationsCount ?? correlationCounts.open;
  const latestOpenAlert = useMemo(() => alerts.find((a) => a.status === 'open') || null, [alerts]);

  return (
    <div data-testid="syslog-siem-view" className="space-y-6">
      {/* Real-Time Active Automated Alert Banner */}
      {openAlertsCount > 0 && (
        <div
          data-testid="syslog-active-alert-banner"
          className="bg-rose-500/10 border border-rose-500/35 rounded-xl px-4 py-3 flex flex-col md:flex-row md:items-center justify-between gap-3"
        >
          <div className="flex items-start md:items-center gap-3 min-w-0">
            <div className="p-2 rounded-lg bg-rose-500/20 text-rose-300 shrink-0">
              <BellRing className="w-4 h-4 animate-pulse" />
            </div>
            <div className="min-w-0">
              <div className="text-xs font-bold text-rose-200 flex items-center gap-2 flex-wrap">
                <span>{openAlertsCount} Active Automated SIEM Alert{openAlertsCount > 1 ? 's' : ''} Require Triage</span>
                {latestOpenAlert && (
                  <span className="font-mono text-[11px] font-medium text-rose-300/90 truncate">
                    Latest: {latestOpenAlert.ruleName} ({latestOpenAlert.matchCount}/{latestOpenAlert.thresholdCount} · {latestOpenAlert.groupKey})
                  </span>
                )}
              </div>
              {latestOpenAlert && (
                <div className="text-[11px] text-rose-200/75 truncate mt-0.5">{latestOpenAlert.summary}</div>
              )}
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setSubTab('alerts')}
              className="px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold transition-colors"
            >
              Inspect Alerts
            </button>
            <button
              type="button"
              onClick={handleAcknowledgeAll}
              className="px-3 py-1.5 rounded-lg bg-slate-900/90 hover:bg-slate-800 border border-rose-500/35 text-rose-200 text-xs font-medium transition-colors"
            >
              Acknowledge All
            </button>
          </div>
        </div>
      )}

      {/* Header Banner */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex items-center gap-3 flex-wrap">
              <div className="p-2.5 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400">
                <Radio className="w-6 h-6" />
              </div>
              <div>
                <h2 className="text-xl font-bold text-slate-100 tracking-tight">
                  On-Premise SIEM Syslog Collector
                </h2>
                <p className="text-sm text-slate-400">
                  Real-time RFC 3164 / RFC 5424 UDP, TCP &amp; HTTP syslog ingestion with automated brute-force &amp; privilege escalation threshold triggers
                </p>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div
              data-testid="syslog-collector-status-badge"
              className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border text-xs font-semibold ${
                isHealthy
                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                  : 'bg-amber-500/10 border-amber-500/30 text-amber-300'
              }`}
            >
              <span
                className={`w-2 h-2 rounded-full ${
                  isHealthy ? 'bg-emerald-400 animate-pulse' : 'bg-amber-400'
                }`}
              />
              {status
                ? `UDP:${status.udpPort} ${status.udpRunning ? 'UP' : 'DOWN'} · TCP:${status.tcpPort} ${status.tcpRunning ? 'UP' : 'DOWN'}`
                : 'Connecting collector...'}
            </div>

            <button
              type="button"
              onClick={() => setLiveStreamEnabled((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-semibold transition-colors ${
                liveStreamEnabled
                  ? 'bg-sky-500/15 border-sky-500/35 text-sky-300 hover:bg-sky-500/25'
                  : 'bg-slate-800 border-slate-700 text-slate-300 hover:bg-slate-700'
              }`}
            >
              {liveStreamEnabled ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
              {liveStreamEnabled ? (sseConnected ? 'Live Stream ON' : 'Stream Connecting...') : 'Stream Paused'}
            </button>

            <button
              type="button"
              onClick={handleExportExecutivePdf}
              disabled={exportingExecPdf}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-semibold transition-colors disabled:opacity-50"
              title="Download SIEM Executive Security Digest PDF"
            >
              <FileDown className="w-3.5 h-3.5 text-emerald-400" />
              {exportingExecPdf ? 'Exporting PDF...' : 'Executive PDF'}
            </button>

            <button
              type="button"
              onClick={() => setShowTestSender((v) => !v)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition-colors"
            >
              <Send className="w-3.5 h-3.5" />
              Send Test Packet
            </button>
          </div>
        </div>

        {/* Collector Listener Controls Row */}
        <div className="mt-5 pt-4 border-t border-slate-800/90 flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <span className="text-slate-400 font-medium">Container Listener Ports:</span>
            <label className="inline-flex items-center gap-1.5 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1">
              <span className="text-slate-400 font-mono">UDP</span>
              <input
                type="number"
                min={1}
                max={65535}
                value={udpPortInput}
                onChange={(e) => setUdpPortInput(e.target.value)}
                className="w-16 bg-transparent text-slate-100 font-mono text-xs focus:outline-none"
              />
            </label>
            <label className="inline-flex items-center gap-1.5 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1">
              <span className="text-slate-400 font-mono">TCP</span>
              <input
                type="number"
                min={1}
                max={65535}
                value={tcpPortInput}
                onChange={(e) => setTcpPortInput(e.target.value)}
                className="w-16 bg-transparent text-slate-100 font-mono text-xs focus:outline-none"
              />
            </label>
            <button
              type="button"
              disabled={listenerBusy}
              onClick={() => handleListenerAction('restart')}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-medium transition-colors disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${listenerBusy ? 'animate-spin' : ''}`} />
              Apply / Restart
            </button>
            <button
              type="button"
              disabled={listenerBusy || (!status?.udpRunning && !status?.tcpRunning)}
              onClick={() => handleListenerAction('stop')}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-rose-950/60 border border-slate-800 hover:border-rose-500/40 text-slate-300 hover:text-rose-300 font-medium transition-colors disabled:opacity-40"
            >
              <Square className="w-3 h-3" />
              Stop Listeners
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
            <div className="flex items-center gap-2">
              <span>
                HTTP Ingest Auth:{' '}
                <strong
                  data-testid="syslog-http-auth-status"
                  className={
                    status?.httpIngestAuthEnabled
                      ? status.ingestTokenConfigured
                        ? 'text-emerald-400'
                        : 'text-amber-300'
                      : 'text-sky-300'
                  }
                >
                  {status?.httpIngestAuthEnabled
                    ? status.ingestTokenConfigured
                      ? 'Enabled (Token Required)'
                      : 'Enabled (Set SYSLOG_INGEST_TOKEN)'
                    : 'Disabled (Open Ingest)'}
                </strong>
              </span>
              <button
                type="button"
                data-testid="syslog-http-auth-toggle"
                disabled={authToggleBusy}
                onClick={() => handleToggleHttpIngestAuth(!status?.httpIngestAuthEnabled)}
                title={
                  status?.httpIngestAuthEnabled
                    ? 'Disable HTTP ingest authentication so any device can forward logs without a token'
                    : 'Enable HTTP ingest authentication to require SYSLOG_INGEST_TOKEN'
                }
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border font-medium transition-colors disabled:opacity-50 ${
                  status?.httpIngestAuthEnabled
                    ? 'bg-emerald-500/15 hover:bg-emerald-500/25 border-emerald-500/40 text-emerald-300'
                    : 'bg-slate-900 hover:bg-slate-800 border-slate-700 text-slate-200'
                }`}
              >
                {status?.httpIngestAuthEnabled ? (
                  <>
                    <Lock className="w-3 h-3" />
                    Disable
                  </>
                ) : (
                  <>
                    <LockOpen className="w-3 h-3" />
                    Enable
                  </>
                )}
              </button>
            </div>
            <span className="text-slate-700 hidden sm:inline">|</span>
            <span>
              Active TCP Clients: <strong className="text-slate-200 font-mono">{status?.activeTcpClients ?? 0}</strong>
            </span>
          </div>
        </div>

        {(status?.udpError || status?.tcpError) && (
          <div className="mt-3 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>
              Listener error: {[status.udpError && `UDP: ${status.udpError}`, status.tcpError && `TCP: ${status.tcpError}`].filter(Boolean).join(' · ')}. Note: In non-root Docker containers, bind port 1514 internally and publish host 514:1514.
            </span>
          </div>
        )}

        {showTestSender && (
          <div className="mt-4 p-4 rounded-xl bg-slate-950 border border-emerald-500/25 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-semibold text-emerald-300 flex items-center gap-1.5">
                <Terminal className="w-4 h-4" />
                Live Syslog Packet Transmitter (Verifies real UDP/TCP socket reception &amp; SIEM rule correlation)
              </div>
              <div className="flex items-center gap-2">
                {(['UDP', 'TCP', 'HTTP'] as const).map((proto) => (
                  <button
                    key={proto}
                    type="button"
                    onClick={() => setTestProtocol(proto)}
                    className={`px-2.5 py-1 rounded-md text-xs font-mono font-semibold border transition-colors ${
                      testProtocol === proto
                        ? 'bg-emerald-500/20 border-emerald-500/40 text-emerald-300'
                        : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {proto}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex flex-wrap gap-2">
              {TEST_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => {
                    setTestPresetId(preset.id);
                    setTestProtocol(preset.protocol);
                    setTestPacketText(preset.buildPacket());
                  }}
                  className={`px-2.5 py-1 rounded-md text-xs border transition-colors ${
                    testPresetId === preset.id
                      ? 'bg-slate-800 border-emerald-500/40 text-slate-100'
                      : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {preset.label}
                </button>
              ))}
            </div>

            <div className="flex flex-col sm:flex-row gap-2">
              <input
                type="text"
                value={testPacketText}
                onChange={(e) => setTestPacketText(e.target.value)}
                placeholder="Enter raw RFC 3164 or RFC 5424 syslog message..."
                className="flex-1 bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
              />
              <button
                type="button"
                disabled={sendingTest}
                onClick={handleSendTestPacket}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition-colors disabled:opacity-50"
              >
                <Send className="w-3.5 h-3.5" />
                {sendingTest ? 'Transmitting...' : `Send via ${testProtocol}`}
              </button>
            </div>
          </div>
        )}
      </div>

      {/* KPI Metrics Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-6 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Stored Syslog Events</span>
            <Database className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono text-slate-100">
            {(status?.totalStoredEvents ?? 0).toLocaleString()}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">SQLite WAL persistent store</div>
        </div>

        <button
          type="button"
          onClick={() => setSubTab('correlations')}
          className="text-left bg-slate-900 border border-slate-800 hover:border-fuchsia-500/40 rounded-xl p-4 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Correlated Incidents</span>
            <GitBranch className={`w-4 h-4 ${openCorrelationsCount > 0 ? 'text-fuchsia-400' : 'text-slate-500'}`} />
          </div>
          <div className={`mt-2 text-2xl font-bold font-mono ${openCorrelationsCount > 0 ? 'text-fuchsia-300' : 'text-slate-100'}`}>
            {openCorrelationsCount.toLocaleString()}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            {(status?.totalCorrelationsCount ?? correlationCounts.total).toLocaleString()} cross-device chains
          </div>
        </button>

        <button
          type="button"
          onClick={() => setSubTab('alerts')}
          className="text-left bg-slate-900 border border-slate-800 hover:border-rose-500/40 rounded-xl p-4 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Open Automated Alerts</span>
            <BellRing className={`w-4 h-4 ${openAlertsCount > 0 ? 'text-rose-400' : 'text-slate-500'}`} />
          </div>
          <div className={`mt-2 text-2xl font-bold font-mono ${openAlertsCount > 0 ? 'text-rose-300' : 'text-slate-100'}`}>
            {openAlertsCount.toLocaleString()}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            {(status?.totalAlertsTriggered ?? alertCounts.total).toLocaleString()} total triggered
          </div>
        </button>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Active Threshold Trackers</span>
            <Flame className="w-4 h-4 text-amber-400" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono text-amber-300">
            {activeTrackers.length}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">In-flight sliding windows</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Ingestion Rate</span>
            <Activity className="w-4 h-4 text-sky-400" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono text-slate-100">
            {status?.eventsPerSecond ?? 0} <span className="text-xs font-normal text-slate-400">eps</span>
          </div>
          <div className="mt-1 text-[11px] text-slate-500">{status?.eventsLastMinute ?? 0} events / last 60s</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Active Alert Rules</span>
            <Sliders className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono text-slate-100">
            {status?.activeRulesCount ?? rules.filter((r) => r.enabled).length}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">of {rules.length} rules · {playbooks.length || 5} playbooks</div>
        </div>
      </div>

      {/* Sub-tab Navigation */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-3">
        {(
          [
            { id: 'logs', label: 'Live Log Explorer', icon: Terminal, badge: totalEvents, highlight: false },
            {
              id: 'correlations',
              label: 'Log Correlation',
              icon: GitBranch,
              badge: openCorrelationsCount > 0 ? openCorrelationsCount : correlationCounts.total,
              highlight: openCorrelationsCount > 0,
            },
            {
              id: 'alerts',
              label: 'Automated Alerts & Triggers',
              icon: BellRing,
              badge: openAlertsCount > 0 ? openAlertsCount : alertCounts.total,
              highlight: openAlertsCount > 0,
            },
            { id: 'rules', label: 'Alerting Rules & Thresholds', icon: ShieldAlert, badge: rules.length, highlight: false },
            {
              id: 'parsers',
              label: 'Custom Parsers (Grok/Regex)',
              icon: Braces,
              badge: status?.activeParsersCount ?? customParsers.filter((p) => p.enabled).length,
              highlight: false,
            },
            {
              id: 'response',
              label: 'Response & Ops',
              icon: Bell,
              badge:
                (status?.silentDevicesCount || 0) > 0
                  ? `${status?.silentDevicesCount} silent`
                  : (status?.activeWebhookChannelsCount ?? 0),
              highlight: (status?.silentDevicesCount || 0) > 0,
            },
            { id: 'sources', label: 'Sources & Analytics', icon: Layers, badge: analytics.topSources.length, highlight: false },
            { id: 'setup', label: 'On-Premise Docker & Forwarders', icon: Server, badge: null, highlight: false },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const active = subTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              data-testid={`syslog-subtab-${tab.id}`}
              onClick={() => setSubTab(tab.id)}
              className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-colors border ${
                active
                  ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-300'
                  : tab.highlight
                    ? 'bg-rose-500/10 border-rose-500/35 text-rose-200 hover:bg-rose-500/20'
                    : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200 hover:bg-slate-800/70'
              }`}
            >
              <Icon className="w-4 h-4" />
              {tab.label}
              {tab.badge !== null && (
                <span
                  className={`px-1.5 py-0.5 rounded text-[11px] font-mono ${
                    tab.highlight ? 'bg-rose-500/30 text-rose-100 font-bold' : 'bg-slate-950/80 text-slate-300'
                  }`}
                >
                  {tab.badge}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* TAB 1: LIVE LOG EXPLORER */}
      {subTab === 'logs' && (
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex flex-col xl:flex-row gap-3">
              <div className="relative flex-1">
                <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search message, hostname, app, source IP, or matched SIEM rule..."
                  className="w-full pl-9 pr-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500"
                />
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                  className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
                >
                  <option value="all">All Severities (0-7)</option>
                  <option value="crit_and_above">Critical &amp; Above (0-2)</option>
                  <option value="warn_and_above">Warning &amp; Above (0-4)</option>
                  <option value="0">0 - Emergency</option>
                  <option value="1">1 - Alert</option>
                  <option value="2">2 - Critical</option>
                  <option value="3">3 - Error</option>
                  <option value="4">4 - Warning</option>
                  <option value="5">5 - Notice</option>
                  <option value="6">6 - Informational</option>
                  <option value="7">7 - Debug</option>
                </select>

                <select
                  value={facilityFilter}
                  onChange={(e) => setFacilityFilter(e.target.value)}
                  className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
                >
                  <option value="all">All Facilities</option>
                  {FACILITIES_LIST.map((fac) => (
                    <option key={fac} value={fac}>
                      {fac}
                    </option>
                  ))}
                </select>

                <select
                  value={protocolFilter}
                  onChange={(e) => setProtocolFilter(e.target.value)}
                  className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
                >
                  <option value="all">All Protocols</option>
                  <option value="UDP">UDP</option>
                  <option value="TCP">TCP</option>
                  <option value="HTTP">HTTP</option>
                </select>

                <select
                  value={deviceTypeFilter}
                  onChange={(e) => setDeviceTypeFilter(e.target.value)}
                  data-testid="syslog-device-type-filter"
                  className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
                >
                  <option value="all">All Device Types</option>
                  <option value="firewall">Firewalls (ASA / FortiGate / PAN-OS / pfSense)</option>
                  <option value="router">Routers (Cisco IOS / MikroTik)</option>
                  <option value="switch">Switches</option>
                  <option value="ids_waf">IDS / WAF</option>
                  <option value="server">Linux / Unix Servers</option>
                  <option value="container">Containers / Docker</option>
                </select>

                <button
                  type="button"
                  onClick={() => setAlertsOnly((v) => !v)}
                  className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border text-xs font-semibold transition-colors ${
                    alertsOnly
                      ? 'bg-rose-500/20 border-rose-500/40 text-rose-300'
                      : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
                  }`}
                >
                  <Filter className="w-3.5 h-3.5" />
                  Alerts Only
                </button>

                <button
                  type="button"
                  data-testid="syslog-ioc-only-filter"
                  onClick={() => setIocOnly((v) => !v)}
                  className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border text-xs font-semibold transition-colors ${
                    iocOnly
                      ? 'bg-amber-500/20 border-amber-500/40 text-amber-200'
                      : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
                  }`}
                >
                  <Database className="w-3.5 h-3.5" />
                  IOC Hits{status?.iocMatchesCount ? ` (${status.iocMatchesCount})` : ''}
                </button>
              </div>
            </div>

            {/* Saved Log Queries Bar */}
            <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-800/80 text-xs">
              <span className="inline-flex items-center gap-1 text-slate-500 font-semibold">
                <Bookmark className="w-3.5 h-3.5 text-emerald-400" />
                Saved Queries:
              </span>
              {savedQueries.map((q) => (
                <div
                  key={q.id}
                  className="inline-flex items-center rounded-lg bg-slate-950 border border-slate-800 overflow-hidden"
                >
                  <button
                    type="button"
                    data-testid={`saved-query-${q.id}`}
                    onClick={() => handleApplySavedQuery(q)}
                    title={q.description || 'Apply saved filter preset'}
                    className="px-2.5 py-1 text-slate-300 hover:text-emerald-300 hover:bg-slate-900 transition-colors"
                  >
                    {q.name}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDeleteSavedQuery(q.id, q.name)}
                    aria-label={`Delete saved query ${q.name}`}
                    className="px-1.5 py-1 text-slate-500 hover:text-rose-400 hover:bg-slate-900 border-l border-slate-800"
                  >
                    ×
                  </button>
                </div>
              ))}
              {showSaveQueryBox ? (
                <div className="inline-flex items-center gap-1.5">
                  <input
                    type="text"
                    data-testid="save-query-name-input"
                    value={saveQueryName}
                    onChange={(e) => setSaveQueryName(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault();
                        handleSaveCurrentQuery();
                      }
                    }}
                    placeholder="Query name..."
                    className="px-2.5 py-1 rounded-lg bg-slate-950 border border-emerald-500/40 text-xs text-slate-100 focus:outline-none w-40"
                  />
                  <button
                    type="button"
                    data-testid="confirm-save-query-btn"
                    onClick={handleSaveCurrentQuery}
                    className="px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold"
                  >
                    Save
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowSaveQueryBox(false)}
                    className="px-2 py-1 rounded-lg bg-slate-800 text-slate-400 hover:text-slate-200"
                  >
                    Cancel
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  data-testid="open-save-query-btn"
                  onClick={() => setShowSaveQueryBox(true)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-950 hover:bg-slate-800 border border-dashed border-slate-700 text-slate-300 transition-colors"
                >
                  <Plus className="w-3 h-3 text-emerald-400" />
                  Save Current Filter
                </button>
              )}
              {(searchQuery || severityFilter !== 'all' || facilityFilter !== 'all' || protocolFilter !== 'all' || deviceTypeFilter !== 'all' || hostFilter || alertsOnly || iocOnly) && (
                <button
                  type="button"
                  onClick={() => {
                    setSearchQuery('');
                    setSeverityFilter('all');
                    setFacilityFilter('all');
                    setProtocolFilter('all');
                    setDeviceTypeFilter('all');
                    setHostFilter('');
                    setAlertsOnly(false);
                    setIocOnly(false);
                  }}
                  className="ml-auto text-slate-400 hover:text-slate-200 underline"
                >
                  Reset Filters
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80 text-xs">
              <div className="flex items-center gap-2 text-slate-400">
                <span>
                  Showing <strong className="text-slate-200">{events.length}</strong> of{' '}
                  <strong className="text-slate-200">{totalEvents.toLocaleString()}</strong> matched events
                </span>
                {hostFilter && (
                  <button
                    type="button"
                    onClick={() => setHostFilter('')}
                    className="px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 font-mono"
                  >
                    host: {hostFilter} ×
                  </button>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => fetchEvents()}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 transition-colors"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${loadingEvents ? 'animate-spin' : ''}`} />
                  Refresh
                </button>
                <button
                  type="button"
                  onClick={() => handleExport('csv')}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 transition-colors"
                >
                  <Download className="w-3.5 h-3.5" />
                  Export CSV
                </button>
                <button
                  type="button"
                  onClick={() => handleExport('json')}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 transition-colors"
                >
                  <Download className="w-3.5 h-3.5" />
                  Export JSON
                </button>
                <button
                  type="button"
                  onClick={handleClearEvents}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border transition-colors ${
                    confirmClear
                      ? 'bg-rose-600 border-rose-500 text-white font-semibold'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-rose-300 hover:border-rose-500/40'
                  }`}
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  {confirmClear ? 'Click Again to Purge' : 'Clear Logs'}
                </button>
              </div>
            </div>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
            {loadingEvents && events.length === 0 ? (
              <div className="p-12 text-center text-slate-400 text-sm">Loading SIEM syslog stream...</div>
            ) : events.length === 0 ? (
              <div className="p-12 text-center space-y-3">
                <Radio className="w-10 h-10 text-slate-600 mx-auto" />
                <div className="text-slate-200 font-semibold">No syslog events received yet</div>
                <p className="text-xs text-slate-400 max-w-lg mx-auto">
                  Point your on-premise Docker log driver, rsyslog, firewall, or network appliance to port{' '}
                  <span className="font-mono text-emerald-400">514 (UDP/TCP)</span>, or run a live brute-force / privilege escalation trigger test.
                </p>
                <div className="flex flex-wrap items-center justify-center gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => handleSimulateBurst('ssh-bruteforce')}
                    disabled={runningBurst !== null}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold disabled:opacity-50"
                  >
                    <Zap className="w-3.5 h-3.5" />
                    Test SSH Brute-Force Trigger (5x UDP)
                  </button>
                  <button
                    type="button"
                    onClick={() => setSubTab('alerts')}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold"
                  >
                    <BellRing className="w-3.5 h-3.5" />
                    Open Automated Alerts
                  </button>
                </div>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="bg-slate-950/90 border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                      <th className="py-2.5 px-3 w-8" />
                      <th className="py-2.5 px-3">Timestamp</th>
                      <th className="py-2.5 px-3">Severity</th>
                      <th className="py-2.5 px-3">Proto / Facility</th>
                      <th className="py-2.5 px-3">Host / App</th>
                      <th className="py-2.5 px-3">Message &amp; SIEM Correlation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 text-xs">
                    {events.map((evt) => {
                      const sev = SEVERITY_BADGE_MAP[evt.severity] || SEVERITY_BADGE_MAP[6];
                      const isExpanded = expandedEventId === evt.id;
                      return (
                        <React.Fragment key={evt.id}>
                          <tr
                            onClick={() => setExpandedEventId(isExpanded ? null : evt.id)}
                            className={`cursor-pointer transition-colors ${
                              evt.alertSeverity
                                ? 'bg-rose-950/15 hover:bg-rose-950/25'
                                : 'hover:bg-slate-800/45'
                            }`}
                          >
                            <td className="py-2.5 px-3 text-slate-500">
                              {isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                            </td>
                            <td className="py-2.5 px-3 font-mono text-slate-300 whitespace-nowrap">
                              {new Date(evt.receivedAt).toLocaleTimeString()}
                              <div className="text-[10px] text-slate-500">
                                {new Date(evt.receivedAt).toLocaleDateString()}
                              </div>
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap">
                              <span className={`inline-block px-2 py-0.5 rounded border text-[10px] font-mono font-semibold ${sev.className}`}>
                                {sev.label}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap font-mono">
                              <span className="text-slate-200">{evt.protocol}</span>
                              <span className="text-slate-600 mx-1">/</span>
                              <span className="text-slate-400">{evt.facilityName}</span>
                              <div className="text-[10px] text-slate-500">{evt.rfcVersion}</div>
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap">
                              <div className="font-mono text-slate-200 font-medium">{evt.hostname}</div>
                              <div className="text-[11px] font-mono text-slate-400">
                                {evt.appName}
                                {evt.procId !== '-' ? `[${evt.procId}]` : ''}
                              </div>
                              {evt.vendor && evt.vendor !== 'Generic Syslog' && (
                                <div className="mt-1 flex items-center gap-1">
                                  <span
                                    className={`inline-block px-1.5 py-0.5 rounded border text-[9px] font-semibold ${
                                      DEVICE_TYPE_META[evt.deviceType || 'unknown']?.badgeClass ||
                                      DEVICE_TYPE_META.unknown.badgeClass
                                    }`}
                                  >
                                    {evt.vendor}
                                  </span>
                                </div>
                              )}
                            </td>
                            <td className="py-2.5 px-3 max-w-2xl">
                              <div className="mb-1 flex items-center gap-1.5 flex-wrap">
                                {evt.alertSeverity && evt.matchedRuleName && (
                                  <span
                                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[10px] font-semibold ${
                                      ALERT_BADGE_MAP[evt.alertSeverity] || ALERT_BADGE_MAP.High
                                    }`}
                                  >
                                    <ShieldAlert className="w-3 h-3" />
                                    SIEM {evt.alertSeverity.toUpperCase()}: {evt.matchedRuleName}
                                  </span>
                                )}
                                {evt.action && evt.action !== 'other' && (
                                  <span
                                    className={`inline-flex items-center px-1.5 py-0.5 rounded border font-mono text-[10px] uppercase font-semibold ${
                                      ACTION_BADGE_MAP[evt.action] || ACTION_BADGE_MAP.other
                                    }`}
                                  >
                                    {evt.action.replace('_', ' ')}
                                  </span>
                                )}
                                {(evt.srcIp || evt.dstIp) && (
                                  <span className="inline-flex items-center px-1.5 py-0.5 rounded bg-slate-950 border border-slate-800 font-mono text-[10px] text-slate-300">
                                    {evt.srcIp || '?'}
                                    {evt.srcPort ? `:${evt.srcPort}` : ''} → {evt.dstIp || '?'}
                                    {evt.dstPort ? `:${evt.dstPort}` : ''}
                                    {evt.netProto ? ` (${evt.netProto})` : ''}
                                  </span>
                                )}
                                {evt.iocMatch && (
                                  <span
                                    data-testid="syslog-ioc-match-badge"
                                    title={`${evt.iocMatch.verdict} IOC (${evt.iocMatch.confidence}%): ${evt.iocMatch.malwareFamily || evt.iocMatch.threatActor || evt.iocMatch.indicator}`}
                                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/20 border border-amber-500/45 text-amber-200 font-mono text-[10px] font-bold"
                                  >
                                    <Database className="w-3 h-3" />
                                    IOC {evt.iocMatch.verdict.toUpperCase()}: {evt.iocMatch.indicator}
                                  </span>
                                )}
                                {evt.matchedParserName && (
                                  <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-indigo-500/15 border border-indigo-500/35 text-indigo-300 font-mono text-[10px]">
                                    <Braces className="w-2.5 h-2.5" />
                                    {evt.matchedParserName}
                                  </span>
                                )}
                              </div>
                              <div className="font-mono text-slate-200 break-words line-clamp-2">{evt.message}</div>
                            </td>
                          </tr>

                          {isExpanded && (
                            <tr className="bg-slate-950/90">
                              <td colSpan={6} className="p-4 space-y-3">
                                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                                  <div className="bg-slate-900 border border-slate-800 rounded-lg p-3 space-y-1">
                                    <div className="text-[10px] uppercase tracking-wider text-slate-500">Transport &amp; Appliance</div>
                                    <div className="font-mono text-slate-200">
                                      {evt.sourceIp}:{evt.sourcePort} ({evt.protocol} · {evt.rfcVersion})
                                    </div>
                                    <div className="text-slate-400">
                                      Vendor / Type:{' '}
                                      <span className="font-mono text-slate-200">
                                        {evt.vendor || 'Generic Syslog'} ({DEVICE_TYPE_META[evt.deviceType || 'unknown']?.label || 'Generic'})
                                      </span>
                                    </div>
                                  </div>
                                  <div className="bg-slate-900 border border-slate-800 rounded-lg p-3 space-y-1">
                                    <div className="text-[10px] uppercase tracking-wider text-slate-500">Normalized SIEM Telemetry</div>
                                    <div className="text-slate-400">
                                      Action:{' '}
                                      <span className="font-mono text-slate-200 uppercase">
                                        {(evt.action || 'other').replace('_', ' ')}
                                      </span>{' '}
                                      · Facility: <span className="font-mono text-slate-200">{evt.facilityName}</span>
                                    </div>
                                    <div className="text-slate-400">
                                      5-Tuple:{' '}
                                      <span className="font-mono text-slate-200">
                                        {evt.srcIp || '—'}{evt.srcPort ? `:${evt.srcPort}` : ''} → {evt.dstIp || '—'}{evt.dstPort ? `:${evt.dstPort}` : ''} {evt.netProto || ''}
                                      </span>
                                    </div>
                                  </div>
                                  <div className="bg-slate-900 border border-slate-800 rounded-lg p-3 space-y-1.5">
                                    <div className="text-[10px] uppercase tracking-wider text-slate-500">Extracted IPv4 Indicators</div>
                                    {evt.extractedIps.length > 0 ? (
                                      <div className="flex flex-wrap gap-1.5">
                                        {evt.extractedIps.map((ip) => (
                                          <div key={ip} className="inline-flex items-center rounded bg-emerald-500/10 border border-emerald-500/30 overflow-hidden">
                                            <button
                                              type="button"
                                              onClick={(e) => {
                                                e.stopPropagation();
                                                if (onPivotTool) {
                                                  onPivotTool('iocdb', ip);
                                                }
                                              }}
                                              title="Investigate IP in IOC Database"
                                              className="inline-flex items-center gap-1 px-2 py-0.5 hover:bg-emerald-500/20 text-emerald-300 font-mono text-[11px]"
                                            >
                                              {ip}
                                              {onPivotTool && <ExternalLink className="w-2.5 h-2.5" />}
                                            </button>
                                            <button
                                              type="button"
                                              data-testid={`event-block-ip-${ip}`}
                                              onClick={(e) => {
                                                e.stopPropagation();
                                                setBlockTarget({
                                                  ip,
                                                  reason: evt.iocMatch
                                                    ? `IOC ${evt.iocMatch.verdict}: ${evt.iocMatch.malwareFamily || ip}`
                                                    : `Syslog event on ${evt.hostname} (${evt.appName})`,
                                                });
                                              }}
                                              title={`Generate firewall block command for ${ip}`}
                                              className="px-1.5 py-0.5 bg-rose-500/15 hover:bg-rose-500/30 text-rose-300 border-l border-emerald-500/30 text-[10px] font-semibold inline-flex items-center gap-0.5"
                                            >
                                              <ShieldBan className="w-2.5 h-2.5" />
                                              Block
                                            </button>
                                          </div>
                                        ))}
                                      </div>
                                    ) : (
                                      <span className="text-slate-500">None extracted</span>
                                    )}
                                  </div>
                                </div>

                                {evt.iocMatch && (
                                  <div className="bg-amber-500/10 border border-amber-500/35 rounded-lg p-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                                    <div className="space-y-0.5">
                                      <div className="font-bold text-amber-200 flex items-center gap-1.5">
                                        <Database className="w-3.5 h-3.5" />
                                        IOC Database Hit: {evt.iocMatch.indicator} ({evt.iocMatch.verdict} · {evt.iocMatch.severity} · {evt.iocMatch.confidence}% confidence)
                                      </div>
                                      <div className="text-amber-200/80">
                                        {evt.iocMatch.malwareFamily || evt.iocMatch.threatActor || 'Matched local Threat IOC indicator'}
                                        {evt.iocMatch.tags.length > 0 ? ` · Tags: ${evt.iocMatch.tags.join(', ')}` : ''}
                                      </div>
                                    </div>
                                    <button
                                      type="button"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        setBlockTarget({
                                          ip: evt.iocMatch!.indicator,
                                          reason: `IOC Match (${evt.iocMatch!.verdict}): ${evt.iocMatch!.malwareFamily || evt.iocMatch!.indicator}`,
                                        });
                                      }}
                                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold shrink-0"
                                    >
                                      <ShieldBan className="w-3.5 h-3.5" />
                                      Block {evt.iocMatch.indicator}
                                    </button>
                                  </div>
                                )}

                                {evt.parsedFields && Object.keys(evt.parsedFields).length > 0 && (
                                  <div className="bg-slate-900 border border-indigo-500/30 rounded-lg p-3 space-y-2">
                                    <div className="flex items-center justify-between gap-2">
                                      <div className="text-[10px] uppercase tracking-wider text-indigo-300 font-semibold flex items-center gap-1.5">
                                        <Braces className="w-3 h-3" />
                                        Custom Parser Extracted Fields ({evt.matchedParserName || 'Custom Parser'})
                                      </div>
                                      <span className="text-[10px] font-mono text-slate-500">
                                        {Object.keys(evt.parsedFields).length} fields
                                      </span>
                                    </div>
                                    <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-1.5">
                                      {Object.entries(evt.parsedFields).map(([fieldKey, fieldVal]) => (
                                        <div
                                          key={fieldKey}
                                          className="flex items-center justify-between gap-2 px-2 py-1 rounded bg-slate-950 border border-slate-800 text-[11px] font-mono"
                                        >
                                          <span className="text-indigo-300 truncate">{fieldKey}</span>
                                          <span className="text-slate-100 truncate" title={fieldVal}>
                                            {fieldVal}
                                          </span>
                                        </div>
                                      ))}
                                    </div>
                                  </div>
                                )}

                                <div>
                                  <div className="flex items-center justify-between gap-2 mb-1">
                                    <div className="text-[10px] uppercase tracking-wider text-slate-500">
                                      Raw Syslog Wire Frame
                                    </div>
                                    <button
                                      type="button"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        setParserSandboxSampleLog(evt.rawMessage);
                                        setSubTab('parsers');
                                      }}
                                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-indigo-500/15 hover:bg-indigo-500/25 border border-indigo-500/35 text-indigo-300 text-[10px] font-semibold transition-colors"
                                    >
                                      <Braces className="w-3 h-3" />
                                      Create Custom Parser from Log
                                    </button>
                                  </div>
                                  <pre className="p-3 rounded-lg bg-slate-900 border border-slate-800 font-mono text-xs text-emerald-300 whitespace-pre-wrap break-all">
                                    {evt.rawMessage}
                                  </pre>
                                </div>
                              </td>
                            </tr>
                          )}
                        </React.Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 1.5: CROSS-SOURCE LOG CORRELATION ENGINE */}
      {subTab === 'correlations' && (
        <div data-testid="syslog-correlations-panel" className="space-y-5">
          {/* Multi-Device Correlation Test Simulator */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  <GitBranch className="w-4 h-4 text-fuchsia-400" />
                  Multi-Device Log Correlation Verification (Firewalls · Routers · Hosts)
                </h3>
                <p className="text-xs text-slate-400">
                  Transmit real vendor-formatted syslog chains over UDP &amp; TCP (Cisco ASA, Cisco IOS, FortiGate, PAN-OS, pfSense, MikroTik, Linux) to verify cross-source correlation playbooks in real time.
                </p>
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
              {CORRELATION_SCENARIOS.map((sc) => (
                <button
                  key={sc.id}
                  type="button"
                  data-testid={`corr-sim-btn-${sc.id}`}
                  disabled={runningCorrelation !== null}
                  onClick={() => handleSimulateCorrelation(sc.id)}
                  className="text-left p-3 rounded-xl bg-slate-950 hover:bg-slate-800/80 border border-slate-800 hover:border-fuchsia-500/40 transition-colors disabled:opacity-50 space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-100">
                      {runningCorrelation === sc.id ? 'Simulating Chain...' : sc.label}
                    </span>
                    <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${ALERT_BADGE_MAP[sc.severity]}`}>
                      {sc.severity}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400">{sc.desc}</div>
                </button>
              ))}
            </div>
          </div>

          {/* Active Cross-Source Correlation Playbooks */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  <Network className="w-4 h-4 text-emerald-400" />
                  Active SIEM Correlation Playbooks
                </h3>
                <p className="text-xs text-slate-400">
                  Automatically correlates normalized telemetry across heterogeneous firewalls, routers, switches, WAFs, and Linux hosts. Click a playbook to filter incidents.
                </p>
              </div>
              {correlationPlaybookFilter !== 'all' && (
                <button
                  type="button"
                  onClick={() => setCorrelationPlaybookFilter('all')}
                  className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-emerald-300"
                >
                  Show All Playbooks
                </button>
              )}
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              {playbooks.map((pb) => {
                const selected = correlationPlaybookFilter === pb.id;
                return (
                  <button
                    key={pb.id}
                    type="button"
                    onClick={() => setCorrelationPlaybookFilter(selected ? 'all' : pb.id)}
                    className={`text-left p-3.5 rounded-xl border transition-colors space-y-2 ${
                      selected
                        ? 'bg-fuchsia-500/10 border-fuchsia-500/45'
                        : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="text-xs font-semibold text-slate-100 leading-snug">{pb.name}</div>
                      <span
                        className={`px-1.5 py-0.5 rounded font-mono text-[10px] font-bold shrink-0 ${
                          pb.hitCount > 0 ? 'bg-fuchsia-500/20 text-fuchsia-300' : 'bg-slate-900 text-slate-500'
                        }`}
                      >
                        {pb.hitCount} hit{pb.hitCount === 1 ? '' : 's'}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 line-clamp-2">{pb.description}</p>
                    <div className="flex flex-wrap items-center justify-between gap-1.5 text-[10px] font-mono">
                      <span className="text-emerald-300/90">{pb.mitreTactic}</span>
                      <span className="text-slate-500">window: {pb.windowSeconds}s</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Correlated Incidents Filter & Controls */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={correlationStatusFilter}
                onChange={(e) => setCorrelationStatusFilter(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200"
              >
                <option value="all">All Statuses ({correlationCounts.total})</option>
                <option value="open">Open ({correlationCounts.open})</option>
                <option value="investigating">Investigating ({correlationCounts.investigating})</option>
                <option value="resolved">Resolved ({correlationCounts.resolved})</option>
              </select>

              <select
                value={correlationSeverityFilter}
                onChange={(e) => setCorrelationSeverityFilter(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200"
              >
                <option value="all">All Severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => fetchCorrelations()}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loadingCorrelations ? 'animate-spin' : ''}`} />
                Refresh
              </button>
              <button
                type="button"
                onClick={handleClearCorrelations}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs transition-colors ${
                  confirmClearCorrelations
                    ? 'bg-rose-600 border-rose-500 text-white font-semibold'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-rose-300 hover:border-rose-500/40'
                }`}
              >
                <Trash2 className="w-3.5 h-3.5" />
                {confirmClearCorrelations ? 'Confirm Clear' : 'Clear Incidents'}
              </button>
            </div>
          </div>

          {/* Correlated Incident Cards */}
          <div className="space-y-3">
            {loadingCorrelations && correlations.length === 0 ? (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-10 text-center text-xs text-slate-400">
                Loading correlated cross-device incidents...
              </div>
            ) : correlations.length === 0 ? (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-10 text-center space-y-2">
                <Shield className="w-9 h-9 text-emerald-500/60 mx-auto" />
                <div className="text-sm font-semibold text-slate-200">No correlated multi-device incidents yet</div>
                <p className="text-xs text-slate-400 max-w-lg mx-auto">
                  When your on-premise firewalls, routers, and servers emit related telemetry for the same attacker IP or target appliance, multi-stage incident timelines appear here automatically. Use any verification scenario above to test live correlation.
                </p>
              </div>
            ) : (
              correlations.map((corr) => {
                const isExpanded = expandedCorrelationId === corr.id;
                return (
                  <div
                    key={corr.id}
                    data-testid="syslog-correlation-card"
                    className={`bg-slate-900 border rounded-xl p-4 space-y-3 ${
                      corr.status === 'open'
                        ? 'border-fuchsia-500/40'
                        : corr.status === 'investigating'
                          ? 'border-amber-500/35'
                          : 'border-slate-800 opacity-75'
                    }`}
                  >
                    <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-3">
                      <div className="space-y-2 min-w-0 flex-1">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span
                            className={`px-2 py-0.5 rounded border text-[10px] font-bold uppercase ${
                              ALERT_BADGE_MAP[corr.severity] || ALERT_BADGE_MAP.High
                            }`}
                          >
                            {corr.severity}
                          </span>
                          <span
                            className={`px-2 py-0.5 rounded border text-[10px] font-semibold uppercase ${
                              corr.status === 'open'
                                ? 'bg-fuchsia-500/15 border-fuchsia-500/35 text-fuchsia-300'
                                : corr.status === 'investigating'
                                  ? 'bg-amber-500/15 border-amber-500/35 text-amber-300'
                                  : 'bg-emerald-500/15 border-emerald-500/35 text-emerald-300'
                            }`}
                          >
                            {corr.status}
                          </span>
                          <h4 className="text-sm font-bold text-slate-100">{corr.playbookName}</h4>
                        </div>

                        <p className="text-xs text-slate-200">{corr.stageSummary}</p>

                        <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                          <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-emerald-300">
                            Entity: {corr.entityKey}
                          </span>
                          <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-300">
                            MITRE: {corr.mitreTactic}
                          </span>
                          <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-sky-300">
                            Devices ({corr.distinctHosts.length}): {corr.distinctHosts.join(' → ')}
                          </span>
                          {corr.distinctPorts.length > 0 && (
                            <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-amber-300">
                              Ports: {corr.distinctPorts.slice(0, 8).join(', ')}
                            </span>
                          )}
                          <span className="text-slate-500">{new Date(corr.createdAt).toLocaleString()}</span>
                        </div>
                      </div>

                      <div className="flex flex-wrap lg:flex-col items-end gap-2 shrink-0">
                        {onPivotTool && /^\d+\.\d+\.\d+\.\d+$/.test(corr.entityKey) && (
                          <button
                            type="button"
                            onClick={() => onPivotTool('iocdb', corr.entityKey)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 text-emerald-300 text-[11px] font-mono"
                          >
                            IOC Lookup {corr.entityKey}
                            <ExternalLink className="w-3 h-3" />
                          </button>
                        )}
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => setExpandedCorrelationId(isExpanded ? null : corr.id)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium"
                          >
                            {isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                            Timeline ({corr.timeline.length})
                          </button>
                          <button
                            type="button"
                            disabled={promotingCaseId === corr.id}
                            onClick={() => handlePromoteCorrelationToCase(corr)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-indigo-500/15 hover:bg-indigo-500/25 border border-indigo-500/35 text-indigo-300 text-xs font-semibold disabled:opacity-50"
                          >
                            <Briefcase className="w-3.5 h-3.5" />
                            Create Case
                          </button>
                          {/^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+:[0-9a-fA-F:]+$/.test(corr.entityKey) && (
                            <button
                              type="button"
                              onClick={() =>
                                setBlockTarget({
                                  ip: corr.entityKey,
                                  reason: `${corr.playbookName} (${corr.mitreTactic})`,
                                })
                              }
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/35 text-rose-300 text-xs font-semibold"
                            >
                              <ShieldBan className="w-3.5 h-3.5" />
                              Block IP
                            </button>
                          )}
                          {corr.status === 'open' && (
                            <button
                              type="button"
                              onClick={() => handleUpdateCorrelationStatus(corr.id, 'investigating')}
                              className="px-2.5 py-1 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-amber-200 text-xs font-medium"
                            >
                              Investigate
                            </button>
                          )}
                          {corr.status !== 'resolved' && (
                            <button
                              type="button"
                              onClick={() => handleUpdateCorrelationStatus(corr.id, 'resolved')}
                              className="px-2.5 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-300 text-xs font-medium"
                            >
                              Resolve
                            </button>
                          )}
                          {corr.status !== 'open' && (
                            <button
                              type="button"
                              onClick={() => handleUpdateCorrelationStatus(corr.id, 'open')}
                              className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs"
                            >
                              Reopen
                            </button>
                          )}
                        </div>
                      </div>
                    </div>

                    {isExpanded && (
                      <div className="pt-3 border-t border-slate-800 space-y-2">
                        <div className="text-[11px] uppercase tracking-wider text-slate-400 font-semibold">
                          Correlated Cross-Device Event Timeline
                        </div>
                        <div className="space-y-2">
                          {corr.timeline.map((step, idx) => (
                            <div
                              key={`${corr.id}-${step.eventId}-${idx}`}
                              className="p-2.5 rounded-lg bg-slate-950 border border-slate-800/90 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                            >
                              <div className="space-y-1 min-w-0">
                                <div className="flex items-center gap-2 flex-wrap">
                                  <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-fuchsia-500/15 border border-fuchsia-500/35 text-fuchsia-200 font-semibold">
                                    {step.stageLabel}
                                  </span>
                                  <span
                                    className={`font-mono text-[10px] px-1.5 py-0.5 rounded border ${
                                      DEVICE_TYPE_META[step.deviceType]?.badgeClass || DEVICE_TYPE_META.unknown.badgeClass
                                    }`}
                                  >
                                    {step.vendor}
                                  </span>
                                  <span className="font-mono text-slate-200 font-semibold">{step.hostname}</span>
                                  <span
                                    className={`font-mono text-[10px] px-1.5 py-0.5 rounded border uppercase ${
                                      ACTION_BADGE_MAP[step.action] || ACTION_BADGE_MAP.other
                                    }`}
                                  >
                                    {step.action.replace('_', ' ')}
                                  </span>
                                  {(step.srcIp || step.dstIp) && (
                                    <span className="font-mono text-[11px] text-slate-400">
                                      {step.srcIp || '?'} → {step.dstIp || '?'}
                                      {step.dstPort ? `:${step.dstPort}` : ''}
                                    </span>
                                  )}
                                </div>
                                <div className="font-mono text-[11px] text-slate-300 break-all">{step.message}</div>
                              </div>
                              <div className="text-[10px] font-mono text-slate-500 whitespace-nowrap shrink-0">
                                #{step.eventId} · {new Date(step.receivedAt).toLocaleTimeString()}
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* TAB 2: AUTOMATED ALERTS & LIVE THRESHOLD TRIGGERS */}
      {subTab === 'alerts' && (
        <div data-testid="syslog-alerts-panel" className="space-y-5">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  <Zap className="w-4 h-4 text-amber-400" />
                  Live Brute-Force &amp; Privilege Escalation Trigger Verification
                </h3>
                <p className="text-xs text-slate-400">
                  Transmit real UDP/TCP syslog bursts through the local collector to validate sliding-window thresholds and real-time alert escalation.
                </p>
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
              {BURST_SCENARIOS.map((sc) => (
                <button
                  key={sc.id}
                  type="button"
                  data-testid={`burst-btn-${sc.id}`}
                  disabled={runningBurst !== null}
                  onClick={() => handleSimulateBurst(sc.id)}
                  className="text-left p-3 rounded-xl bg-slate-950 hover:bg-slate-800/80 border border-slate-800 hover:border-emerald-500/40 transition-colors disabled:opacity-50 space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-100">
                      {runningBurst === sc.id ? 'Transmitting...' : sc.label}
                    </span>
                    <span
                      className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${
                        ALERT_BADGE_MAP[sc.severity]
                      }`}
                    >
                      {sc.severity}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400">{sc.desc}</div>
                </button>
              ))}
            </div>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  <Flame className="w-4 h-4 text-amber-400" />
                  Active Sliding-Window Threshold Counters
                </h3>
                <p className="text-xs text-slate-400">
                  Sources currently accumulating matching events toward a multi-event threshold before triggering an automated alert.
                </p>
              </div>
              <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 font-mono text-xs text-slate-300">
                {activeTrackers.length} active
              </span>
            </div>

            {activeTrackers.length === 0 ? (
              <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800/80 text-xs text-slate-500">
                No partial threshold bursts in flight. When an IP or host accumulates failed logins below a rule&apos;s threshold (e.g. 3/5 SSH failures), live progress appears here automatically.
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {activeTrackers.map((tr) => {
                  const pct = Math.min(100, Math.round((tr.currentCount / Math.max(1, tr.thresholdCount)) * 100));
                  return (
                    <div
                      key={tr.key}
                      className="p-3.5 rounded-xl bg-slate-950 border border-amber-500/25 space-y-2"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="text-xs font-semibold text-slate-100 truncate">{tr.ruleName}</div>
                        <span className="font-mono text-xs font-bold text-amber-300 shrink-0">
                          {tr.currentCount} / {tr.thresholdCount}
                        </span>
                      </div>
                      <div className="w-full h-2 rounded-full bg-slate-900 overflow-hidden">
                        <div
                          className="h-full rounded-full bg-amber-500 transition-all duration-300"
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                      <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                        <span>
                          {GROUP_BY_LABELS[tr.groupBy]}: <strong className="text-slate-200">{tr.groupKey}</strong>
                        </span>
                        <span className="inline-flex items-center gap-1 text-amber-300/90">
                          <Clock className="w-3 h-3" />
                          {tr.remainingSeconds}s left
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={alertStatusFilter}
                onChange={(e) => setAlertStatusFilter(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200"
              >
                <option value="all">All Statuses ({alertCounts.total})</option>
                <option value="open">Open ({alertCounts.open})</option>
                <option value="acknowledged">Acknowledged ({alertCounts.acknowledged})</option>
                <option value="resolved">Resolved ({alertCounts.resolved})</option>
              </select>

              <select
                value={alertCategoryFilter}
                onChange={(e) => setAlertCategoryFilter(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200"
              >
                <option value="all">All Categories</option>
                <option value="Brute Force">Brute Force / Credential Access</option>
                <option value="Privilege Escalation">Privilege Escalation</option>
                <option value="Web Application">Web Application Attack</option>
                <option value="Perimeter">Perimeter / Firewall</option>
                <option value="Container">Container &amp; Runtime</option>
              </select>

              <select
                value={alertSeverityFilter}
                onChange={(e) => setAlertSeverityFilter(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200"
              >
                <option value="all">All Severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => fetchAlerts()}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loadingAlerts ? 'animate-spin' : ''}`} />
                Refresh
              </button>
              <button
                type="button"
                disabled={alertCounts.open === 0}
                onClick={handleAcknowledgeAll}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-500/35 text-xs text-emerald-300 font-medium disabled:opacity-40"
              >
                <CheckCheck className="w-3.5 h-3.5" />
                Acknowledge All Open
              </button>
              <button
                type="button"
                onClick={handleClearAlerts}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs transition-colors ${
                  confirmClearAlerts
                    ? 'bg-rose-600 border-rose-500 text-white font-semibold'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-rose-300 hover:border-rose-500/40'
                }`}
              >
                <Trash2 className="w-3.5 h-3.5" />
                {confirmClearAlerts ? 'Confirm Clear Alerts' : 'Clear Alerts'}
              </button>
            </div>
          </div>

          <div className="space-y-3">
            {loadingAlerts && alerts.length === 0 ? (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-10 text-center text-xs text-slate-400">
                Loading automated SIEM alerts...
              </div>
            ) : alerts.length === 0 ? (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-10 text-center space-y-2">
                <CheckCircle2 className="w-9 h-9 text-emerald-500/60 mx-auto" />
                <div className="text-sm font-semibold text-slate-200">No automated alerts match the current filter</div>
                <p className="text-xs text-slate-400">
                  Use any trigger test button above or forward live on-premise syslogs to see real-time brute-force and privilege escalation alerts here.
                </p>
              </div>
            ) : (
              alerts.map((al) => (
                <div
                  key={al.id}
                  data-testid="syslog-alert-card"
                  className={`bg-slate-900 border rounded-xl p-4 space-y-3 ${
                    al.status === 'open'
                      ? 'border-rose-500/35'
                      : al.status === 'acknowledged'
                        ? 'border-amber-500/25'
                        : 'border-slate-800 opacity-75'
                  }`}
                >
                  <div className="flex flex-col md:flex-row md:items-start justify-between gap-3">
                    <div className="space-y-1.5 min-w-0 flex-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span
                          className={`px-2 py-0.5 rounded border text-[10px] font-bold uppercase ${
                            ALERT_BADGE_MAP[al.alertSeverity] || ALERT_BADGE_MAP.High
                          }`}
                        >
                          {al.alertSeverity}
                        </span>
                        <span
                          className={`px-2 py-0.5 rounded border text-[10px] font-semibold uppercase ${
                            al.status === 'open'
                              ? 'bg-rose-500/15 border-rose-500/35 text-rose-300'
                              : al.status === 'acknowledged'
                                ? 'bg-amber-500/15 border-amber-500/35 text-amber-300'
                                : 'bg-emerald-500/15 border-emerald-500/35 text-emerald-300'
                          }`}
                        >
                          {al.status}
                        </span>
                        <h4 className="text-sm font-bold text-slate-100">{al.ruleName}</h4>
                        <span className="text-[11px] text-slate-400">· {al.category}</span>
                      </div>

                      <p className="text-xs text-slate-200">{al.summary}</p>

                      <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono text-slate-400">
                        <span>
                          Trigger:{' '}
                          <strong className="text-rose-300">
                            {al.matchCount}/{al.thresholdCount} hits
                          </strong>{' '}
                          in {al.windowSeconds}s
                        </span>
                        <span>
                          Host: <strong className="text-slate-200">{al.hostname}</strong> ({al.appName})
                        </span>
                        <span>
                          Key ({GROUP_BY_LABELS[al.groupBy]}):{' '}
                          <strong className="text-emerald-300">{al.groupKey}</strong>
                        </span>
                        <span>{new Date(al.createdAt).toLocaleString()}</span>
                      </div>

                      <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800/90 font-mono text-[11px] text-slate-300 break-all">
                        {al.sampleMessage}
                      </div>
                    </div>

                    <div className="flex flex-wrap md:flex-col items-end gap-2 shrink-0">
                      {al.sourceIp && onPivotTool && (
                        <button
                          type="button"
                          onClick={() => onPivotTool('iocdb', al.sourceIp)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 text-emerald-300 text-[11px] font-mono"
                        >
                          IOC Lookup {al.sourceIp}
                          <ExternalLink className="w-3 h-3" />
                        </button>
                      )}
                      <button
                        type="button"
                        disabled={promotingCaseId === al.id}
                        onClick={() => handlePromoteAlertToCase(al)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-indigo-500/15 hover:bg-indigo-500/25 border border-indigo-500/35 text-indigo-300 text-[11px] font-semibold disabled:opacity-50"
                      >
                        <Briefcase className="w-3 h-3" />
                        Create Case
                      </button>
                      {al.sourceIp && /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+:[0-9a-fA-F:]+$/.test(al.sourceIp) && al.sourceIp !== '127.0.0.1' && (
                        <button
                          type="button"
                          data-testid={`alert-block-ip-${al.id}`}
                          onClick={() =>
                            setBlockTarget({
                              ip: al.sourceIp,
                              reason: `${al.ruleName} on ${al.hostname}`,
                            })
                          }
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/35 text-rose-300 text-[11px] font-semibold"
                        >
                          <ShieldBan className="w-3 h-3" />
                          Block {al.sourceIp}
                        </button>
                      )}
                      <div className="flex items-center gap-1.5">
                        {al.status === 'open' && (
                          <button
                            type="button"
                            onClick={() => handleUpdateAlertStatus(al.id, 'acknowledged')}
                            className="px-2.5 py-1 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-amber-200 text-xs font-medium"
                          >
                            Acknowledge
                          </button>
                        )}
                        {al.status !== 'resolved' && (
                          <button
                            type="button"
                            onClick={() => handleUpdateAlertStatus(al.id, 'resolved')}
                            className="px-2.5 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-300 text-xs font-medium"
                          >
                            Resolve
                          </button>
                        )}
                        {al.status !== 'open' && (
                          <button
                            type="button"
                            onClick={() => handleUpdateAlertStatus(al.id, 'open')}
                            className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs"
                          >
                            Reopen
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* TAB 3: ALERTING RULES & THRESHOLDS */}
      {subTab === 'rules' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">Automated Alerting Rules &amp; Sliding-Window Thresholds</h3>
              <p className="text-xs text-slate-400">
                Configure pattern matching, grouping keys (Attacker IP / Hostname / Forwarder IP), threshold counts, time windows, and cooldown suppression.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setShowNewRuleForm((v) => !v)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition-colors"
            >
              <Plus className="w-4 h-4" />
              {showNewRuleForm ? 'Cancel' : 'New Alerting Rule'}
            </button>
          </div>

          {showNewRuleForm && (
            <form
              onSubmit={handleCreateRule}
              className="bg-slate-900 border border-emerald-500/30 rounded-xl p-5 space-y-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-sm font-semibold text-emerald-300">Create Automated SIEM Alerting Rule</div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[11px] text-slate-400">Quick Templates:</span>
                  {RULE_TEMPLATES.map((tpl) => (
                    <button
                      key={tpl.label}
                      type="button"
                      onClick={() => setNewRule({ ...tpl.values })}
                      className="px-2 py-1 rounded bg-slate-950 hover:bg-slate-800 border border-slate-800 text-[11px] text-emerald-300"
                    >
                      {tpl.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <label className="space-y-1 text-xs">
                  <span className="text-slate-300 font-medium">Rule Name *</span>
                  <input
                    required
                    type="text"
                    value={newRule.name}
                    onChange={(e) => setNewRule((p) => ({ ...p, name: e.target.value }))}
                    placeholder="e.g., PostgreSQL Auth Failure Brute-Force"
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-emerald-500"
                  />
                </label>

                <label className="space-y-1 text-xs">
                  <span className="text-slate-300 font-medium">Threat Category</span>
                  <input
                    type="text"
                    value={newRule.category}
                    onChange={(e) => setNewRule((p) => ({ ...p, category: e.target.value }))}
                    placeholder="e.g., Brute Force / Credential Access"
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-emerald-500"
                  />
                </label>

                <label className="space-y-1 text-xs md:col-span-2">
                  <span className="text-slate-300 font-medium">Match Pattern (Regex or Substring) *</span>
                  <input
                    required
                    type="text"
                    value={newRule.pattern}
                    onChange={(e) => setNewRule((p) => ({ ...p, pattern: e.target.value }))}
                    placeholder="e.g., (password authentication failed|fatal: no pg_hba\\.conf entry)"
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
                  />
                </label>

                <label className="space-y-1 text-xs md:col-span-2">
                  <span className="text-slate-300 font-medium">Description</span>
                  <input
                    type="text"
                    value={newRule.description}
                    onChange={(e) => setNewRule((p) => ({ ...p, description: e.target.value }))}
                    placeholder="Describe what this threshold rule detects and recommended SOC triage action..."
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-emerald-500"
                  />
                </label>

                <label className="space-y-1 text-xs">
                  <span className="text-slate-300 font-medium">Alert Severity</span>
                  <select
                    value={newRule.alertSeverity}
                    onChange={(e) =>
                      setNewRule((p) => ({ ...p, alertSeverity: e.target.value as SiemAlertSeverity }))
                    }
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-emerald-500"
                  >
                    <option value="Critical">Critical (P1)</option>
                    <option value="High">High (P2)</option>
                    <option value="Medium">Medium (P3)</option>
                    <option value="Low">Low (P4)</option>
                  </select>
                </label>

                <label className="space-y-1 text-xs">
                  <span className="text-slate-300 font-medium">Group Threshold By</span>
                  <select
                    value={newRule.groupBy}
                    onChange={(e) =>
                      setNewRule((p) => ({ ...p, groupBy: e.target.value as SyslogRuleGroupBy }))
                    }
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-emerald-500"
                  >
                    <option value="extracted_ip">Extracted Attacker IP (Best for Brute-Force)</option>
                    <option value="hostname">Target Hostname (Best for PrivEsc)</option>
                    <option value="source_ip">Forwarder Source IP</option>
                    <option value="global">Global (All Sources Combined)</option>
                  </select>
                </label>

                <div className="grid grid-cols-3 gap-3">
                  <label className="space-y-1 text-xs">
                    <span className="text-slate-300 font-medium">Threshold Hits</span>
                    <input
                      type="number"
                      min={1}
                      max={1000}
                      value={newRule.thresholdCount}
                      onChange={(e) => setNewRule((p) => ({ ...p, thresholdCount: Number(e.target.value) || 1 }))}
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 font-mono text-slate-100"
                    />
                  </label>
                  <label className="space-y-1 text-xs">
                    <span className="text-slate-300 font-medium">Window (s)</span>
                    <input
                      type="number"
                      min={5}
                      max={86400}
                      value={newRule.windowSeconds}
                      onChange={(e) => setNewRule((p) => ({ ...p, windowSeconds: Number(e.target.value) || 60 }))}
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 font-mono text-slate-100"
                    />
                  </label>
                  <label className="space-y-1 text-xs">
                    <span className="text-slate-300 font-medium">Cooldown (s)</span>
                    <input
                      type="number"
                      min={0}
                      max={86400}
                      value={newRule.cooldownSeconds}
                      onChange={(e) => setNewRule((p) => ({ ...p, cooldownSeconds: Number(e.target.value) || 0 }))}
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 font-mono text-slate-100"
                    />
                  </label>
                </div>

                <label className="space-y-1 text-xs">
                  <span className="text-slate-300 font-medium">Facility Filter (Optional)</span>
                  <select
                    value={newRule.facilityFilter}
                    onChange={(e) => setNewRule((p) => ({ ...p, facilityFilter: e.target.value }))}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-emerald-500"
                  >
                    <option value="">Any Facility</option>
                    {FACILITIES_LIST.map((fac) => (
                      <option key={fac} value={fac}>
                        {fac}
                      </option>
                    ))}
                  </select>
                </label>

                <div className="flex flex-wrap items-center gap-4 pt-2 text-xs text-slate-300 md:col-span-2">
                  <label className="inline-flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={newRule.isRegex}
                      onChange={(e) => setNewRule((p) => ({ ...p, isRegex: e.target.checked }))}
                      className="accent-emerald-500"
                    />
                    Use Regular Expression
                  </label>
                  <label className="inline-flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={newRule.escalateToThreatHistory}
                      onChange={(e) => setNewRule((p) => ({ ...p, escalateToThreatHistory: e.target.checked }))}
                      className="accent-emerald-500"
                    />
                    Escalate Triggered Alerts to SIEM Threat History
                  </label>
                </div>
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowNewRuleForm(false)}
                  className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingRule}
                  className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white disabled:opacity-50"
                >
                  {savingRule ? 'Saving...' : 'Save Alerting Rule'}
                </button>
              </div>
            </form>
          )}

          <div className="space-y-3">
            {loadingRules && rules.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-400">Loading SIEM rules...</div>
            ) : (
              rules.map((rule) => {
                const isEditing = editingRuleId === rule.id && editDraft !== null;
                return (
                  <div
                    key={rule.id}
                    className={`bg-slate-900 border rounded-xl p-4 transition-colors ${
                      isEditing
                        ? 'border-emerald-500/45'
                        : rule.enabled
                          ? 'border-slate-800'
                          : 'border-slate-800/60 opacity-65'
                    }`}
                  >
                    {isEditing && editDraft ? (
                      <div className="space-y-3">
                        <div className="text-xs font-semibold text-emerald-300">
                          Editing Alerting Rule &amp; Threshold Trigger
                        </div>
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                          <label className="space-y-1">
                            <span className="text-slate-400">Rule Name</span>
                            <input
                              type="text"
                              value={editDraft.name}
                              onChange={(e) => setEditDraft({ ...editDraft, name: e.target.value })}
                              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-slate-100"
                            />
                          </label>
                          <label className="space-y-1">
                            <span className="text-slate-400">Category</span>
                            <input
                              type="text"
                              value={editDraft.category}
                              onChange={(e) => setEditDraft({ ...editDraft, category: e.target.value })}
                              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-slate-100"
                            />
                          </label>
                          <label className="space-y-1 md:col-span-2">
                            <span className="text-slate-400">Match Pattern</span>
                            <input
                              type="text"
                              value={editDraft.pattern}
                              onChange={(e) => setEditDraft({ ...editDraft, pattern: e.target.value })}
                              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 font-mono text-slate-100"
                            />
                          </label>
                          <label className="space-y-1">
                            <span className="text-slate-400">Alert Severity</span>
                            <select
                              value={editDraft.alertSeverity}
                              onChange={(e) =>
                                setEditDraft({ ...editDraft, alertSeverity: e.target.value as SiemAlertSeverity })
                              }
                              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-slate-100"
                            >
                              <option value="Critical">Critical</option>
                              <option value="High">High</option>
                              <option value="Medium">Medium</option>
                              <option value="Low">Low</option>
                            </select>
                          </label>
                          <label className="space-y-1">
                            <span className="text-slate-400">Group By</span>
                            <select
                              value={editDraft.groupBy}
                              onChange={(e) =>
                                setEditDraft({ ...editDraft, groupBy: e.target.value as SyslogRuleGroupBy })
                              }
                              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-slate-100"
                            >
                              <option value="extracted_ip">Extracted Attacker IP</option>
                              <option value="hostname">Target Hostname</option>
                              <option value="source_ip">Forwarder Source IP</option>
                              <option value="global">Global</option>
                            </select>
                          </label>
                          <div className="grid grid-cols-3 gap-2 md:col-span-2">
                            <label className="space-y-1">
                              <span className="text-slate-400">Threshold Hits</span>
                              <input
                                type="number"
                                min={1}
                                max={1000}
                                value={editDraft.thresholdCount}
                                onChange={(e) =>
                                  setEditDraft({ ...editDraft, thresholdCount: Number(e.target.value) || 1 })
                                }
                                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 font-mono text-slate-100"
                              />
                            </label>
                            <label className="space-y-1">
                              <span className="text-slate-400">Window (s)</span>
                              <input
                                type="number"
                                min={5}
                                max={86400}
                                value={editDraft.windowSeconds}
                                onChange={(e) =>
                                  setEditDraft({ ...editDraft, windowSeconds: Number(e.target.value) || 60 })
                                }
                                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 font-mono text-slate-100"
                              />
                            </label>
                            <label className="space-y-1">
                              <span className="text-slate-400">Cooldown (s)</span>
                              <input
                                type="number"
                                min={0}
                                max={86400}
                                value={editDraft.cooldownSeconds}
                                onChange={(e) =>
                                  setEditDraft({ ...editDraft, cooldownSeconds: Number(e.target.value) || 0 })
                                }
                                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 font-mono text-slate-100"
                              />
                            </label>
                          </div>
                        </div>
                        <div className="flex items-center justify-end gap-2 pt-1">
                          <button
                            type="button"
                            onClick={() => {
                              setEditingRuleId(null);
                              setEditDraft(null);
                            }}
                            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
                          >
                            Cancel
                          </button>
                          <button
                            type="button"
                            disabled={savingEdit}
                            onClick={() => handleSaveRuleEdit(rule.id)}
                            className="px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white disabled:opacity-50"
                          >
                            {savingEdit ? 'Saving...' : 'Save Thresholds'}
                          </button>
                        </div>
                      </div>
                    ) : (
                      <div className="flex flex-col md:flex-row md:items-start justify-between gap-3">
                        <div className="space-y-1.5 flex-1 min-w-0">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span
                              className={`px-2 py-0.5 rounded border text-[10px] font-semibold ${
                                ALERT_BADGE_MAP[rule.alertSeverity] || ALERT_BADGE_MAP.High
                              }`}
                            >
                              {rule.alertSeverity}
                            </span>
                            <h4 className="text-sm font-semibold text-slate-100">{rule.name}</h4>
                            <span className="text-[11px] text-slate-500">· {rule.category}</span>
                          </div>
                          {rule.description && <p className="text-xs text-slate-400">{rule.description}</p>}
                          <div className="flex flex-wrap items-center gap-3 pt-1 text-[11px] font-mono text-slate-400">
                            <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-emerald-300 break-all">
                              {rule.isRegex ? `/${rule.pattern}/i` : `"${rule.pattern}"`}
                            </span>
                            <span>
                              Trigger: <strong className="text-slate-200">{rule.thresholdCount}x</strong> /{' '}
                              <strong className="text-slate-200">{rule.windowSeconds}s</strong>
                            </span>
                            <span>
                              Group: <strong className="text-sky-300">{GROUP_BY_LABELS[rule.groupBy]}</strong>
                            </span>
                            <span>
                              Cooldown: <strong className="text-slate-200">{rule.cooldownSeconds}s</strong>
                            </span>
                            {rule.facilityFilter && (
                              <span>
                                Facility: <strong className="text-slate-200">{rule.facilityFilter}</strong>
                              </span>
                            )}
                          </div>
                        </div>

                        <div className="flex items-center gap-2.5 shrink-0">
                          <div className="text-right text-xs mr-1">
                            <div className="font-mono font-semibold text-slate-200">{rule.hitCount} alerts</div>
                            <div className="text-[10px] text-slate-500">
                              {rule.lastTriggeredAt
                                ? `Last: ${new Date(rule.lastTriggeredAt).toLocaleTimeString()}`
                                : 'Never triggered'}
                            </div>
                          </div>

                          <button
                            type="button"
                            onClick={() => startEditingRule(rule)}
                            title="Tune threshold & trigger parameters"
                            className="p-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-300 hover:text-emerald-300 hover:border-emerald-500/40 transition-colors"
                          >
                            <Pencil className="w-3.5 h-3.5" />
                          </button>

                          <button
                            type="button"
                            onClick={() => handleToggleRule(rule)}
                            className={`px-3 py-1.5 rounded-lg border text-xs font-semibold transition-colors ${
                              rule.enabled
                                ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-300 hover:bg-emerald-500/25'
                                : 'bg-slate-800 border-slate-700 text-slate-400 hover:text-slate-200'
                            }`}
                          >
                            {rule.enabled ? 'Enabled' : 'Disabled'}
                          </button>

                          <button
                            type="button"
                            onClick={() => handleDeleteRule(rule.id, rule.name)}
                            title="Delete rule"
                            className="p-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-400 hover:text-rose-400 hover:border-rose-500/40 transition-colors"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* TAB 4: SOURCES & ANALYTICS */}
      {subTab === 'sources' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
              <h3 className="text-sm font-semibold text-slate-100">RFC Severity Distribution</h3>
              {analytics.bySeverity.length === 0 ? (
                <p className="text-xs text-slate-500">No severity metrics yet.</p>
              ) : (
                <div className="space-y-3">
                  {analytics.bySeverity.map((item) => {
                    const meta = SEVERITY_BADGE_MAP[item.severity] || SEVERITY_BADGE_MAP[6];
                    const pct = Math.max(4, Math.round((item.count / maxSeverityCount) * 100));
                    return (
                      <div key={item.severity} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-mono text-slate-300">
                            {item.severity} — {item.name}
                          </span>
                          <span className="font-mono text-slate-200 font-semibold">{item.count.toLocaleString()}</span>
                        </div>
                        <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden">
                          <div className={`h-full rounded-full ${meta.barColor}`} style={{ width: `${pct}%` }} />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
              <h3 className="text-sm font-semibold text-slate-100">Top Syslog Facilities</h3>
              {analytics.byFacility.length === 0 ? (
                <p className="text-xs text-slate-500">No facility metrics yet.</p>
              ) : (
                <div className="space-y-3">
                  {analytics.byFacility.map((item) => {
                    const pct = Math.max(4, Math.round((item.count / maxFacilityCount) * 100));
                    return (
                      <div key={item.facility} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-mono text-slate-300">{item.facility}</span>
                          <span className="font-mono text-slate-200 font-semibold">{item.count.toLocaleString()}</span>
                        </div>
                        <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden">
                          <div className="h-full rounded-full bg-emerald-500" style={{ width: `${pct}%` }} />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
            <div className="p-4 border-b border-slate-800 flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">Active On-Premise Log Sources</h3>
                <p className="text-xs text-slate-400">
                  Hosts, containers, and network appliances currently forwarding syslog streams
                </p>
              </div>
              <button
                type="button"
                onClick={() => fetchEvents(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Refresh
              </button>
            </div>

            {analytics.topSources.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-500">No reporting sources detected yet.</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-slate-950/80 border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                      <th className="py-2.5 px-4">Hostname</th>
                      <th className="py-2.5 px-4">Vendor / Type</th>
                      <th className="py-2.5 px-4">Source IP</th>
                      <th className="py-2.5 px-4">Protocol</th>
                      <th className="py-2.5 px-4">Events</th>
                      <th className="py-2.5 px-4">SIEM Alerts</th>
                      <th className="py-2.5 px-4">Last Seen</th>
                      <th className="py-2.5 px-4 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {analytics.topSources.map((src) => (
                      <tr key={`${src.hostname}-${src.sourceIp}`} className="hover:bg-slate-800/40">
                        <td className="py-2.5 px-4 font-mono text-slate-200 font-medium">{src.hostname}</td>
                        <td className="py-2.5 px-4">
                          <span
                            className={`inline-block px-2 py-0.5 rounded border text-[10px] font-semibold ${
                              DEVICE_TYPE_META[src.deviceType || 'unknown']?.badgeClass ||
                              DEVICE_TYPE_META.unknown.badgeClass
                            }`}
                          >
                            {src.vendor || 'Generic Syslog'}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-slate-400">{src.sourceIp}</td>
                        <td className="py-2.5 px-4 font-mono text-emerald-300">{src.protocol}</td>
                        <td className="py-2.5 px-4 font-mono text-slate-200">{src.eventCount.toLocaleString()}</td>
                        <td className="py-2.5 px-4 font-mono">
                          <span className={src.alertCount > 0 ? 'text-rose-400 font-semibold' : 'text-slate-500'}>
                            {src.alertCount}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-slate-400">
                          {new Date(src.lastSeen).toLocaleString()}
                        </td>
                        <td className="py-2.5 px-4 text-right">
                          <button
                            type="button"
                            onClick={() => {
                              setHostFilter(src.hostname);
                              setSubTab('logs');
                            }}
                            className="px-2.5 py-1 rounded bg-slate-800 hover:bg-emerald-600/20 border border-slate-700 hover:border-emerald-500/40 text-slate-200 hover:text-emerald-300 transition-colors"
                          >
                            Filter Logs
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 5: ON-PREMISE DOCKER & FORWARDERS SETUP */}
      {subTab === 'setup' && (
        <div className="space-y-5">
          <div className="bg-emerald-500/10 border border-emerald-500/25 rounded-xl p-4 flex items-start gap-3">
            <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
            <div className="text-xs text-slate-200 space-y-1">
              <div className="font-semibold text-emerald-300">Ready for On-Premise Docker Deployment</div>
              <p className="text-slate-300">
                A production <code className="font-mono text-emerald-300">Dockerfile</code> and{' '}
                <code className="font-mono text-emerald-300">docker-compose.yml</code> are included at the project root.
                The container binds non-root port <code className="font-mono text-emerald-300">{collectorUdpPort}</code> internally while Docker publishes standard host port{' '}
                <code className="font-mono text-emerald-300">514/udp</code> and <code className="font-mono text-emerald-300">514/tcp</code> with a persistent SQLite volume.
              </p>
            </div>
          </div>

          {(
            [
              {
                key: 'compose',
                title: '1. On-Premise Docker Compose Deployment (docker-compose.yml)',
                subtitle: 'Run `docker compose up -d --build` to expose port 3000 (UI) and 514 UDP/TCP (Syslog SIEM).',
                code: dockerSnippets.compose,
              },
              {
                key: 'dockerDriver',
                title: '2. Forward Other Docker Containers via Native Syslog Log Driver',
                subtitle: 'Attach this logging block to any on-premise container service in Docker Compose.',
                code: dockerSnippets.dockerDriver,
              },
              {
                key: 'rsyslog',
                title: '3. Forward Linux Servers (Ubuntu / Debian / RHEL) via rsyslog',
                subtitle: 'Uses queued TCP RFC 5424 delivery so logs buffer locally if the SIEM restarts.',
                code: dockerSnippets.rsyslog,
              },
              {
                key: 'ciscoIosAsa',
                title: '4. Cisco IOS / NX-OS Routers, Switches & ASA/FTD Firewalls',
                subtitle: 'Auto-parsed into Cisco vendor telemetry, 5-tuples, ACL denials, and %SYS-5-CONFIG_I tampering correlation.',
                code: dockerSnippets.ciscoIosAsa,
              },
              {
                key: 'fortigate',
                title: '5. Fortinet FortiGate Firewalls (FortiOS)',
                subtitle: 'Parses key=value devname, srcip/dstip/dstport, proto, and deny/accept actions for multi-device correlation.',
                code: dockerSnippets.fortigate,
              },
              {
                key: 'paloAlto',
                title: '6. Palo Alto Networks PAN-OS Firewalls',
                subtitle: 'Parses TRAFFIC and THREAT syslog records for perimeter-to-internal attack chain correlation.',
                code: dockerSnippets.paloAlto,
              },
              {
                key: 'pfsenseMikrotik',
                title: '7. pfSense / OPNsense & MikroTik RouterOS',
                subtitle: 'Automatically extracts filterlog CSV 5-tuples and RouterOS firewall drop telemetry.',
                code: dockerSnippets.pfsenseMikrotik,
              },
              {
                key: 'syslogNg',
                title: '8. Generic Network Appliances via syslog-ng',
                subtitle: 'Standard RFC 5424 TCP forwarder configuration for perimeter devices and relays.',
                code: dockerSnippets.syslogNg,
              },
              {
                key: 'httpCurl',
                title: '9. HTTP Batch Ingestion API (Fluent Bit / Vector / Logstash / Scripts)',
                subtitle: status?.httpIngestAuthEnabled
                  ? 'HTTP Ingest Auth is currently Enabled — include SYSLOG_INGEST_TOKEN as a Bearer token, or click Disable above for open device forwarding.'
                  : 'HTTP Ingest Auth is currently Disabled — any on-premise device can POST syslog payloads without a token. Click Enable above to enforce SYSLOG_INGEST_TOKEN.',
                code: dockerSnippets.httpCurl,
              },
            ] as const
          ).map((block) => (
            <div key={block.key} className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-3">
                <div>
                  <h4 className="text-sm font-semibold text-slate-100">{block.title}</h4>
                  <p className="text-xs text-slate-400">{block.subtitle}</p>
                </div>
                <button
                  type="button"
                  onClick={() => copyToClipboard(block.key, block.code)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 shrink-0 transition-colors"
                >
                  {copiedSnippet === block.key ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      Copy
                    </>
                  )}
                </button>
              </div>
              <pre className="p-4 bg-slate-950 text-xs font-mono text-slate-200 overflow-x-auto leading-relaxed">
                {block.code}
              </pre>
            </div>
          ))}
        </div>
      )}

      {/* TAB: CUSTOM REGEX / GROK PARSERS */}
      {subTab === 'parsers' && (
        <SyslogCustomParsersPanel
          parsers={customParsers}
          grokPatterns={grokPatterns}
          templates={parserTemplates}
          loading={loadingParsers}
          initialSampleLog={parserSandboxSampleLog}
          onClearInitialSampleLog={() => setParserSandboxSampleLog(null)}
          onParsersChanged={() => {
            fetchParsers();
            fetchStatus();
          }}
          onSendSampleToLiveSiem={async (rawLog) => {
            const res = await fetch('/api/siem/syslog/test', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ protocol: 'HTTP', rawPacket: rawLog }),
            });
            const data = await res.json();
            if (!res.ok) {
              addToast(data.error || 'Failed to ingest sample syslog line.', 'error');
              return;
            }
            addToast('Ingested sample log into live SIEM pipeline — check Live Log Explorer & match counters.', 'success');
            setTimeout(() => {
              fetchEvents(true);
              fetchCorrelations(true);
              fetchAlerts(true);
              fetchParsers();
              fetchStatus();
            }, 250);
          }}
        />
      )}
      {/* TAB: RESPONSE & OPS (Webhooks, Heartbeats, Retention, Block Generator) */}
      {subTab === 'response' && (
        <SyslogResponsePanel
          onStatusUpdated={() => {
            fetchStatus();
            fetchAlerts(true);
            fetchEvents(true);
          }}
          onOpenBlockModal={(ip, reason) => setBlockTarget({ ip, reason })}
        />
      )}

      {/* One-Click Firewall Block Command Modal */}
      <FirewallBlockModal
        ip={blockTarget?.ip || null}
        reason={blockTarget?.reason}
        onClose={() => setBlockTarget(null)}
      />
    </div>
  );
}
