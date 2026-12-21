import React, { useState, useEffect, useMemo } from 'react';
import { Shield, Activity, Globe, Search, Server, Database, Terminal, Wrench, Calculator, ShieldCheck, Key, LayoutDashboard, ArrowRight, Sun, Moon, Settings as SettingsIcon, Mail, Fingerprint as FingerprintIcon, ShieldAlert, Radar, FileText, Sliders, ArrowUpDown, Check, RotateCcw, GripVertical, MapPin, Radio, Briefcase, Lock, Unlock, Zap, Crosshair } from 'lucide-react';
import { clsx } from 'clsx';
import { twMerge } from 'tailwind-merge';

import { ToastProvider } from './components/Toast';
import DnsLookup from './components/DnsLookup';
import PingTool from './components/PingTool';
import PortScanner from './components/PortScanner';
import NmapScanner from './components/NmapScanner';
import ZmapScanner from './components/ZmapScanner';
import WpScanner from './components/WpScanner';
import CveSearch from './components/CveSearch';
import NetworkTools from './components/NetworkTools';
import IpCalculator from './components/IpCalculator';
import WebAnalysis from './components/WebAnalysis';
import PasswordGenerator from './components/PasswordGenerator';
import SettingsView from './components/SettingsView';
import EmailTester from './components/EmailTester';
import SmtpTester from './components/SmtpTester';
import PcapAnalyzer from './components/PcapAnalyzer';
import BrowserFingerprint from './components/BrowserFingerprint';
import NetworkMap from './components/NetworkMap';
import WebshellScanner from './components/WebshellScanner';
import VulnerabilityScanner from './components/VulnerabilityScanner';
import ThreatIntelligence from './components/ThreatIntelligence';
import OsintHub from './components/OsintHub';
import GlobalThreatOriginMap from './components/GlobalThreatOriginMap';
import SecurityReportGenerator from './components/SecurityReportGenerator';
import GlobalHeaderSearch from './components/GlobalHeaderSearch';
import SecurityMonitoringService from './components/SecurityMonitoringService';
import ThreatHistoryView from './components/ThreatHistoryView';
import MetaDefenderSandbox from './components/MetaDefenderSandbox';
import PerformanceMetricsWidget from './components/PerformanceMetricsWidget';
import NetworkLatencyWidget from './components/NetworkLatencyWidget';
import LiveThreatFeedWidget from './components/LiveThreatFeedWidget';
import ThreatHeatmapWidget from './components/ThreatHeatmapWidget';
import MetasploitWorkspace from './components/MetasploitWorkspace';
import IocDatabaseView from './components/IocDatabaseView';
import SyslogSiemView from './components/SyslogSiemView';
import SocCasesGovernanceView from './components/SocCasesGovernanceView';
import SoarDefenseHubView from './components/SoarDefenseHubView';
import type { IncomingSandboxPayload } from './components/SoarTestSandbox';
import SiemOpsDashboardWidget from './components/SiemOpsDashboardWidget';
import DashboardQuickActions, {
  QuickActionResultPanel,
  type QuickActionPanelData,
} from './components/DashboardQuickActions';
import DashboardCustomizer, { ALL_DASHBOARD_WIDGETS } from './components/DashboardCustomizer';
import DashboardWidgetFrame, { reorderIdList } from './components/DashboardWidgetFrame';
import { SecurityMonitorProvider, useSecurityMonitor } from './context/SecurityMonitorContext';
import { SocAuthProvider, useSocAuth } from './context/SocAuthContext';
import { IpInspectProvider, useIpInspect } from './context/IpInspectContext';
import type { NetSecConfigBackup } from './utils/configBackup';

export function cn(...inputs: (string | undefined | null | false)[]) {
  return twMerge(clsx(inputs));
}

export default function App() {
  const [activeTab, setActiveTab] = useState('dashboard');

  return (
    <ToastProvider>
      <SocAuthProvider>
        <SecurityMonitorProvider onNavigateToSecmon={() => setActiveTab('secmon')}>
          <IpInspectProvider onNavigateTab={setActiveTab}>
            <AppContent activeTab={activeTab} setActiveTab={setActiveTab} />
          </IpInspectProvider>
        </SecurityMonitorProvider>
      </SocAuthProvider>
    </ToastProvider>
  );
}

function AppContent({
  activeTab,
  setActiveTab,
}: {
  activeTab: string;
  setActiveTab: React.Dispatch<React.SetStateAction<string>>;
}) {
  const {
    isMonitoring,
    unacknowledgedCount,
    unackLiveFeedCount,
    totalUnacknowledgedThreats,
    highestUnackSeverity,
    isSseConnected,
    lastAccessedAtMs,
    newEventsSinceLastAccessCount,
    highestNewEventSeverity,
    markDashboardEventsSeen,
  } = useSecurityMonitor();
  const { status: socAuthStatus, user: socUser, openAuthModal } = useSocAuth();
  const { inspectIp } = useIpInspect();
  const [quickInspectInput, setQuickInspectInput] = useState('');
  const [globalTarget, setGlobalTarget] = useState<string | null>(null);
  const [secmonActiveSection, setSecmonActiveSection] = useState<'asset_monitor' | 'ports' | 'alerts'>('asset_monitor');
  const [isDark, setIsDark] = useState(true);
  const [tabOrder, setTabOrder] = useState<string[]>([]);
  const [coreToolsOrder, setCoreToolsOrder] = useState<string[]>([]);

  const [isCustomizerOpen, setIsCustomizerOpen] = useState(false);
  const [quickActionPanel, setQuickActionPanel] = useState<QuickActionPanelData | null>(null);
  const [pendingSandboxPayload, setPendingSandboxPayload] = useState<IncomingSandboxPayload | null>(null);

  const navigateToSecmonSection = (section: 'asset_monitor' | 'ports' | 'alerts') => {
    setSecmonActiveSection(section);
    setActiveTab('secmon');
    window.setTimeout(() => {
      const el = document.getElementById(`secmon-panel-${section}`);
      if (el) {
        el.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    }, 60);
  };

  // Sidebar Enabled Tabs State
  const [enabledTabIds, setEnabledTabIds] = useState<string[]>(() => {
    const saved = localStorage.getItem('netsec_enabled_tabs');
    if (saved) {
      try {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) {
          let next = [...parsed];
          const migratedGeoMap = localStorage.getItem('netsec_migrated_threatgeomap_v1');
          if (!migratedGeoMap) {
            if (!next.includes('threatgeomap')) next = [...next, 'threatgeomap'];
            localStorage.setItem('netsec_migrated_threatgeomap_v1', '1');
          }
          const migratedMetasploit = localStorage.getItem('netsec_migrated_metasploit_v1');
          if (!migratedMetasploit) {
            if (!next.includes('metasploit')) next = [...next, 'metasploit'];
            localStorage.setItem('netsec_migrated_metasploit_v1', '1');
          }
          const migratedIocDb = localStorage.getItem('netsec_migrated_iocdb_v1');
          if (!migratedIocDb) {
            if (!next.includes('iocdb')) next = [...next, 'iocdb'];
            localStorage.setItem('netsec_migrated_iocdb_v1', '1');
          }
          const migratedSyslogSiem = localStorage.getItem('netsec_migrated_syslogsiem_v1');
          if (!migratedSyslogSiem) {
            if (!next.includes('syslogsiem')) next = [...next, 'syslogsiem'];
            localStorage.setItem('netsec_migrated_syslogsiem_v1', '1');
          }
          const migratedSocCases = localStorage.getItem('netsec_migrated_soccases_v1');
          if (!migratedSocCases) {
            if (!next.includes('soccases')) next = [...next, 'soccases'];
            localStorage.setItem('netsec_migrated_soccases_v1', '1');
          }
          const migratedSoarHub = localStorage.getItem('netsec_migrated_soarhub_v1');
          if (!migratedSoarHub) {
            if (!next.includes('soarhub')) next = [...next, 'soarhub'];
            localStorage.setItem('netsec_migrated_soarhub_v1', '1');
          }
          if (!migratedGeoMap || !migratedMetasploit || !migratedIocDb || !migratedSyslogSiem || !migratedSocCases || !migratedSoarHub) {
            localStorage.setItem('netsec_enabled_tabs', JSON.stringify(next));
          }
          return next;
        }
      } catch (e) {}
    }
    localStorage.setItem('netsec_migrated_threatgeomap_v1', '1');
    localStorage.setItem('netsec_migrated_metasploit_v1', '1');
    localStorage.setItem('netsec_migrated_iocdb_v1', '1');
    localStorage.setItem('netsec_migrated_syslogsiem_v1', '1');
    localStorage.setItem('netsec_migrated_soccases_v1', '1');
    localStorage.setItem('netsec_migrated_soarhub_v1', '1');
    return [
      'dashboard', 'metadefender', 'secmon', 'syslogsiem', 'soccases', 'soarhub', 'threathistory', 'networkmap', 'reportgen',
      'iocdb', 'threatgeomap', 'fingerprint', 'dns', 'ping', 'portscan', 'nmap', 'zmap',
      'nettools', 'webanalysis', 'smtp', 'emailtest', 'webshell', 'vulnscan', 'metasploit',
      'threatintel', 'osint', 'pcap', 'ipcalc', 'wpscan', 'cve', 'password', 'settings'
    ];
  });

  // Dashboard Enabled Services/Widgets State
  const [enabledWidgetIds, setEnabledWidgetIds] = useState<string[]>(() => {
    const saved = localStorage.getItem('netsec_enabled_widgets');
    if (saved) {
      try {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) {
          let next = [...parsed];
          const migratedNetLatency = localStorage.getItem('netsec_migrated_netlatency_v1');
          if (!migratedNetLatency) {
            if (!next.includes('netlatency')) next = ['netlatency', ...next];
            localStorage.setItem('netsec_migrated_netlatency_v1', '1');
          }
          const migratedLiveThreat = localStorage.getItem('netsec_migrated_livethreatfeed_v1');
          if (!migratedLiveThreat) {
            if (!next.includes('livethreatfeed')) next = ['livethreatfeed', ...next];
            localStorage.setItem('netsec_migrated_livethreatfeed_v1', '1');
          }
          const migratedThreatHeatmap = localStorage.getItem('netsec_migrated_threatheatmap_v1');
          if (!migratedThreatHeatmap) {
            if (!next.includes('threatmap')) next = ['threatmap', ...next];
            localStorage.setItem('netsec_migrated_threatheatmap_v1', '1');
          }
          const migratedSiemOps = localStorage.getItem('netsec_migrated_siemops_v1');
          if (!migratedSiemOps) {
            if (!next.includes('siemops')) next = ['siemops', ...next];
            localStorage.setItem('netsec_migrated_siemops_v1', '1');
          }
          if (!migratedNetLatency || !migratedLiveThreat || !migratedThreatHeatmap || !migratedSiemOps) {
            localStorage.setItem('netsec_enabled_widgets', JSON.stringify(next));
          }
          return next;
        }
      } catch (e) {}
    }
    localStorage.setItem('netsec_migrated_netlatency_v1', '1');
    localStorage.setItem('netsec_migrated_livethreatfeed_v1', '1');
    localStorage.setItem('netsec_migrated_threatheatmap_v1', '1');
    localStorage.setItem('netsec_migrated_siemops_v1', '1');
    return ALL_DASHBOARD_WIDGETS.map(w => w.id);
  });

  // Dashboard Widget Ordering State
  const [widgetOrder, setWidgetOrder] = useState<string[]>(() => {
    const defaultOrder = ALL_DASHBOARD_WIDGETS.map(w => w.id);
    const saved = localStorage.getItem('netsec_widget_order');
    if (saved) {
      try {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) {
          const validSet = new Set(defaultOrder);
          const cleaned = parsed.filter((id): id is string => typeof id === 'string' && validSet.has(id));
          const missing = defaultOrder.filter(id => !cleaned.includes(id));
          return [...cleaned, ...missing];
        }
      } catch (e) {}
    }
    return defaultOrder;
  });

  // Dashboard Drag-and-Drop State
  const [isCompactReorder, setIsCompactReorder] = useState(false);
  const [draggedWidgetId, setDraggedWidgetId] = useState<string | null>(null);
  const [widgetDropTarget, setWidgetDropTarget] = useState<{ id: string; position: 'before' | 'after' } | null>(null);

  // Core Tools Grid Drag-and-Drop State
  const [draggedCoreToolId, setDraggedCoreToolId] = useState<string | null>(null);
  const [coreToolDropTargetId, setCoreToolDropTargetId] = useState<string | null>(null);

  const handleToggleTab = (tabId: string) => {
    setEnabledTabIds(prev => {
      const next = prev.includes(tabId) ? prev.filter(id => id !== tabId) : [...prev, tabId];
      localStorage.setItem('netsec_enabled_tabs', JSON.stringify(next));
      return next;
    });
  };

  const handleSelectAllTabs = () => {
    const allIds = tabs.map(t => t.id);
    setEnabledTabIds(allIds);
    localStorage.setItem('netsec_enabled_tabs', JSON.stringify(allIds));
  };

  const handleResetTabs = () => {
    const defaultTabs = [
      'dashboard', 'metadefender', 'secmon', 'syslogsiem', 'soccases', 'soarhub', 'threathistory', 'networkmap', 'reportgen',
      'iocdb', 'threatgeomap', 'fingerprint', 'dns', 'ping', 'portscan', 'nmap', 'zmap',
      'nettools', 'webanalysis', 'smtp', 'emailtest', 'webshell', 'vulnscan', 'metasploit',
      'threatintel', 'osint', 'pcap', 'ipcalc', 'wpscan', 'cve', 'password', 'settings'
    ];
    setEnabledTabIds(defaultTabs);
    localStorage.setItem('netsec_enabled_tabs', JSON.stringify(defaultTabs));
  };

  const handleToggleWidget = (widgetId: string) => {
    setEnabledWidgetIds(prev => {
      const next = prev.includes(widgetId) ? prev.filter(id => id !== widgetId) : [...prev, widgetId];
      localStorage.setItem('netsec_enabled_widgets', JSON.stringify(next));
      return next;
    });
  };

  const handleReorderWidgets = (nextOrder: string[]) => {
    setWidgetOrder(nextOrder);
    localStorage.setItem('netsec_widget_order', JSON.stringify(nextOrder));
  };

  const handleSelectAllWidgets = () => {
    const allWidgetIds = ALL_DASHBOARD_WIDGETS.map(w => w.id);
    setEnabledWidgetIds(allWidgetIds);
    localStorage.setItem('netsec_enabled_widgets', JSON.stringify(allWidgetIds));
  };

  const handleResetWidgets = () => {
    const defaultWidgets = ALL_DASHBOARD_WIDGETS.map(w => w.id);
    setEnabledWidgetIds(defaultWidgets);
    setWidgetOrder(defaultWidgets);
    localStorage.setItem('netsec_enabled_widgets', JSON.stringify(defaultWidgets));
    localStorage.setItem('netsec_widget_order', JSON.stringify(defaultWidgets));
  };

  const handleResetWidgetOrderOnly = () => {
    const defaultOrder = ALL_DASHBOARD_WIDGETS.map(w => w.id);
    handleReorderWidgets(defaultOrder);
  };

  useEffect(() => {
    const savedTheme = localStorage.getItem('theme');
    const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
    
    if (savedTheme === 'light' || (!savedTheme && !prefersDark)) {
      setIsDark(false);
      document.documentElement.classList.remove('dark');
    } else {
      setIsDark(true);
      document.documentElement.classList.add('dark');
    }

    const savedTabs = localStorage.getItem('tabOrder');
    if (savedTabs) {
      try { setTabOrder(JSON.parse(savedTabs)); } catch (e) {}
    }
    
    const savedCoreTools = localStorage.getItem('coreToolsOrder');
    if (savedCoreTools) {
      try { setCoreToolsOrder(JSON.parse(savedCoreTools)); } catch (e) {}
    }
  }, []);

  const applyTheme = (theme: 'dark' | 'light') => {
    if (theme === 'light') {
      document.documentElement.classList.remove('dark');
      localStorage.setItem('theme', 'light');
      setIsDark(false);
    } else {
      document.documentElement.classList.add('dark');
      localStorage.setItem('theme', 'dark');
      setIsDark(true);
    }
  };

  const toggleTheme = () => {
    applyTheme(isDark ? 'light' : 'dark');
  };

  const handleRestoreConfig = (config: NetSecConfigBackup) => {
    applyTheme(config.uiLayout.theme);

    setTabOrder(config.uiLayout.tabOrder);
    localStorage.setItem('tabOrder', JSON.stringify(config.uiLayout.tabOrder));

    setCoreToolsOrder(config.uiLayout.coreToolsOrder);
    localStorage.setItem('coreToolsOrder', JSON.stringify(config.uiLayout.coreToolsOrder));

    setEnabledTabIds(config.tabs.enabledTabIds);
    localStorage.setItem('netsec_enabled_tabs', JSON.stringify(config.tabs.enabledTabIds));

    setEnabledWidgetIds(config.widgets.enabledWidgetIds);
    localStorage.setItem('netsec_enabled_widgets', JSON.stringify(config.widgets.enabledWidgetIds));

    setWidgetOrder(config.widgets.widgetOrder);
    localStorage.setItem('netsec_widget_order', JSON.stringify(config.widgets.widgetOrder));
  };

  const tabs = [
    // Overview & SIEM Monitoring
    { id: 'dashboard', name: 'Dashboard Overview', category: 'Overview & SIEM', icon: LayoutDashboard },
    { id: 'syslogsiem', name: 'SIEM Syslog Collector', category: 'Overview & SIEM', icon: Radio },
    { id: 'soccases', name: 'SOC Cases & Governance', category: 'Overview & SIEM', icon: Briefcase },
    { id: 'soarhub', name: 'SOAR & Defense Hub', category: 'Overview & SIEM', icon: Zap },
    { id: 'threathistory', name: 'SIEM Threat History', category: 'Overview & SIEM', icon: ShieldAlert },
    { id: 'networkmap', name: 'Network Topology Map', category: 'Overview & SIEM', icon: Globe },
    { id: 'reportgen', name: 'Security Report Generator', category: 'Overview & SIEM', icon: FileText },

    // Dedicated Security Monitoring Service Menu
    { id: 'secmon', name: 'Security Monitoring Service', category: 'Security Monitoring Service', icon: Activity },

    // CDR & Sandbox Analysis
    { id: 'metadefender', name: 'CDR & Sandbox (MetaDefender)', category: 'CDR & Sandbox', icon: ShieldCheck },

    // Vulnerability & Auditing
    { id: 'metasploit', name: 'Metasploit', category: 'Vulnerability & Auditing', icon: Terminal },
    { id: 'vulnscan', name: 'php2shell & Vuln Scanner', category: 'Vulnerability & Auditing', icon: ShieldAlert },
    { id: 'webshell', name: 'Webshell File Scanner', category: 'Vulnerability & Auditing', icon: ShieldAlert },
    { id: 'wpscan', name: 'WP Scanner', category: 'Vulnerability & Auditing', icon: Search },
    { id: 'cve', name: 'CVE Search', category: 'Vulnerability & Auditing', icon: Database },

    // Intelligence & Recon
    { id: 'iocdb', name: 'IOC Database', category: 'Intelligence & Recon', icon: Database },
    { id: 'threatgeomap', name: 'Global Threat Origin Map', category: 'Intelligence & Recon', icon: MapPin },
    { id: 'osint', name: 'OSINT Intelligence Hub', category: 'Intelligence & Recon', icon: Radar },
    { id: 'threatintel', name: 'Threat Intelligence', category: 'Intelligence & Recon', icon: ShieldCheck },
    { id: 'webanalysis', name: 'Web Analysis', category: 'Intelligence & Recon', icon: ShieldCheck },
    { id: 'dns', name: 'DNS Record Lookup', category: 'Intelligence & Recon', icon: Globe },
    { id: 'fingerprint', name: 'Browser Fingerprint', category: 'Intelligence & Recon', icon: FingerprintIcon },

    // Network Diagnostics
    { id: 'portscan', name: 'Port Scanner', category: 'Network Diagnostics', icon: Server },
    { id: 'nmap', name: 'Nmap Scanner', category: 'Network Diagnostics', icon: Terminal },
    { id: 'zmap', name: 'ZMap Scanner', category: 'Network Diagnostics', icon: Globe },
    { id: 'nettools', name: 'Network Tools', category: 'Network Diagnostics', icon: Wrench },
    { id: 'ping', name: 'Ping Monitor', category: 'Network Diagnostics', icon: Activity },
    { id: 'pcap', name: 'PCAP Analyzer', category: 'Network Diagnostics', icon: Activity },
    { id: 'ipcalc', name: 'IP Calculator & Geolocation', category: 'Network Diagnostics', icon: Calculator },

    // Utilities & System
    { id: 'smtp', name: 'SMTP Tester', category: 'Utilities & System', icon: Mail },
    { id: 'emailtest', name: 'Email Security Tester', category: 'Utilities & System', icon: ShieldCheck },
    { id: 'password', name: 'Password Generator', category: 'Utilities & System', icon: Key },
    { id: 'settings', name: 'Settings', category: 'Utilities & System', icon: SettingsIcon },
  ];

  const categories = [
    'Overview & SIEM',
    'Security Monitoring Service',
    'CDR & Sandbox',
    'Vulnerability & Auditing',
    'Intelligence & Recon',
    'Network Diagnostics',
    'Utilities & System'
  ];

  const coreTools = [
    { id: 'metadefender', name: 'CDR & Sandbox (MetaDefender)', desc: 'Content Disarm & Reconstruction, 30+ Multi-AV engine scanning.', icon: ShieldCheck, color: 'text-emerald-500', bg: 'bg-emerald-500/10' },
    { id: 'osint', name: 'OSINT Intelligence Hub', desc: 'Perform multi-entity queries for IPs, domains, emails, usernames, and hashes.', icon: Radar, color: 'text-cyan-400', bg: 'bg-cyan-400/10' },
    { id: 'ipcalc', name: 'IP Calculator', desc: 'Calculate subnets, masks, and host ranges.', icon: Calculator, color: 'text-blue-400', bg: 'bg-blue-400/10' },
    { id: 'nmap', name: 'Nmap Scanner', desc: 'Perform advanced network discovery and security auditing.', icon: Terminal, color: 'text-emerald-600 dark:text-emerald-400', bg: 'bg-emerald-400/10' },
    { id: 'zmap', name: 'ZMap Scanner', desc: 'Fast single-port network scanner for Internet-wide surveys.', icon: Globe, color: 'text-indigo-400', bg: 'bg-indigo-400/10' },
    { id: 'webanalysis', name: 'Web Analysis', desc: 'Analyze security headers, SSL certs, and subdomains.', icon: ShieldCheck, color: 'text-purple-400', bg: 'bg-purple-400/10' },
    { id: 'pcap', name: 'PCAP Analyzer', desc: 'Analyze network traffic captures for security findings.', icon: Activity, color: 'text-red-400', bg: 'bg-red-400/10' },
    { id: 'password', name: 'Password Generator', desc: 'Generate cryptographically secure passwords.', icon: Key, color: 'text-amber-400', bg: 'bg-amber-400/10' },
  ];

  const filteredTabs = [...tabs]
    .filter(t => enabledTabIds.includes(t.id) || t.id === 'dashboard')
    .sort((a, b) => {
      if (tabOrder.length === 0) return 0;
      const indexA = tabOrder.indexOf(a.id);
      const indexB = tabOrder.indexOf(b.id);
      const posA = indexA === -1 ? 999 : indexA;
      const posB = indexB === -1 ? 999 : indexB;
      return posA - posB;
    });

  const sortedCoreTools = [...coreTools].sort((a, b) => {
    if (coreToolsOrder.length === 0) return 0;
    const indexA = coreToolsOrder.indexOf(a.id);
    const indexB = coreToolsOrder.indexOf(b.id);
    const posA = indexA === -1 ? 999 : indexA;
    const posB = indexB === -1 ? 999 : indexB;
    return posA - posB;
  });

  const orderedEnabledWidgets = useMemo(() => {
    const metaMap = new Map(ALL_DASHBOARD_WIDGETS.map(w => [w.id, w]));
    return widgetOrder
      .filter(id => enabledWidgetIds.includes(id) && metaMap.has(id))
      .map(id => metaMap.get(id)!);
  }, [widgetOrder, enabledWidgetIds]);

  const isCustomWidgetOrder = useMemo(() => {
    const defaultOrder = ALL_DASHBOARD_WIDGETS.map(w => w.id);
    return widgetOrder.some((id, idx) => defaultOrder[idx] !== id);
  }, [widgetOrder]);

  const handleMoveVisibleWidget = (widgetId: string, direction: -1 | 1) => {
    const visibleIds = orderedEnabledWidgets.map(w => w.id);
    const currentIdx = visibleIds.indexOf(widgetId);
    const targetIdx = currentIdx + direction;
    if (currentIdx === -1 || targetIdx < 0 || targetIdx >= visibleIds.length) return;
    const targetId = visibleIds[targetIdx];
    const nextOrder = reorderIdList(
      widgetOrder,
      widgetId,
      targetId,
      direction < 0 ? 'before' : 'after'
    );
    handleReorderWidgets(nextOrder);
  };

  const handleWidgetDragStart = (widgetId: string, e: React.DragEvent<HTMLDivElement>) => {
    setDraggedWidgetId(widgetId);
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('application/x-netsec-widget', widgetId);
    e.dataTransfer.setData('text/plain', widgetId);
  };

  const handleWidgetDragOver = (widgetId: string, e: React.DragEvent<HTMLDivElement>) => {
    const isWidgetDrag =
      draggedWidgetId !== null || e.dataTransfer.types.includes('application/x-netsec-widget');
    if (!isWidgetDrag || draggedWidgetId === widgetId) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = 'move';
    const rect = e.currentTarget.getBoundingClientRect();
    const pos: 'before' | 'after' = e.clientY < rect.top + rect.height / 2 ? 'before' : 'after';
    if (widgetDropTarget?.id !== widgetId || widgetDropTarget.position !== pos) {
      setWidgetDropTarget({ id: widgetId, position: pos });
    }
  };

  const handleWidgetDragLeave = (widgetId: string, e: React.DragEvent<HTMLDivElement>) => {
    if (!e.currentTarget.contains(e.relatedTarget as Node)) {
      if (widgetDropTarget?.id === widgetId) {
        setWidgetDropTarget(null);
      }
    }
  };

  const handleWidgetDrop = (widgetId: string, e: React.DragEvent<HTMLDivElement>) => {
    const sourceId = draggedWidgetId || e.dataTransfer.getData('application/x-netsec-widget');
    if (!sourceId || sourceId === widgetId) {
      setDraggedWidgetId(null);
      setWidgetDropTarget(null);
      return;
    }
    e.preventDefault();
    const rect = e.currentTarget.getBoundingClientRect();
    const pos: 'before' | 'after' = e.clientY < rect.top + rect.height / 2 ? 'before' : 'after';
    handleReorderWidgets(reorderIdList(widgetOrder, sourceId, widgetId, pos));
    setDraggedWidgetId(null);
    setWidgetDropTarget(null);
  };

  const handleWidgetDragEnd = () => {
    setDraggedWidgetId(null);
    setWidgetDropTarget(null);
  };

  const handleReorderCoreToolCard = (draggedId: string, targetId: string) => {
    if (draggedId === targetId) return;
    const baseOrder = coreToolsOrder.length > 0 ? coreToolsOrder : coreTools.map(t => t.id);
    const fullOrder = [
      ...baseOrder.filter(id => coreTools.some(t => t.id === id)),
      ...coreTools.map(t => t.id).filter(id => !baseOrder.includes(id))
    ];
    const fromIdx = fullOrder.indexOf(draggedId);
    const toIdx = fullOrder.indexOf(targetId);
    if (fromIdx === -1 || toIdx === -1) return;
    const next = [...fullOrder];
    const [moved] = next.splice(fromIdx, 1);
    next.splice(toIdx, 0, moved);
    setCoreToolsOrder(next);
    localStorage.setItem('coreToolsOrder', JSON.stringify(next));
  };

  const renderDashboardWidgetContent = (widgetId: string) => {
    switch (widgetId) {
      case 'siemops':
        return <SiemOpsDashboardWidget onNavigateTab={setActiveTab} />;
      case 'livethreatfeed':
        return (
          <LiveThreatFeedWidget
            onLookupCve={(cveId) => {
              setGlobalTarget(cveId);
              setActiveTab('cve');
            }}
          />
        );
      case 'netlatency':
        return (
          <NetworkLatencyWidget
            onOpenThresholdSettings={() => setActiveTab('settings')}
          />
        );
      case 'threatmap':
        return (
          <ThreatHeatmapWidget
            onInvestigateIp={(ip) => {
              setGlobalTarget(ip);
              setActiveTab('osint');
            }}
          />
        );
      case 'perfmetrics':
        return <PerformanceMetricsWidget />;
      case 'metadefender':
        return <MetaDefenderSandbox initialTarget={globalTarget} />;
      case 'networkmap':
        return (
          <NetworkMap
            onScanAction={(tool, target) => {
              setGlobalTarget(target);
              setActiveTab(tool);
            }}
          />
        );
      case 'reportgen':
        return <SecurityReportGenerator />;
      case 'secmon':
        return <SecurityMonitoringService />;
      case 'threathistory':
        return <ThreatHistoryView />;
      case 'coretools':
        return (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {sortedCoreTools.map((tool) => {
              const Icon = tool.icon;
              const isCardDragging = draggedCoreToolId === tool.id;
              const isCardDropTarget = coreToolDropTargetId === tool.id && draggedCoreToolId !== tool.id;
              return (
                <div
                  key={tool.id}
                  draggable
                  onDragStart={(e) => {
                    e.stopPropagation();
                    setDraggedCoreToolId(tool.id);
                    e.dataTransfer.effectAllowed = 'move';
                    e.dataTransfer.setData('application/x-netsec-coretool', tool.id);
                  }}
                  onDragOver={(e) => {
                    if (!draggedCoreToolId && !e.dataTransfer.types.includes('application/x-netsec-coretool')) {
                      return;
                    }
                    e.preventDefault();
                    e.stopPropagation();
                    e.dataTransfer.dropEffect = 'move';
                    if (coreToolDropTargetId !== tool.id) {
                      setCoreToolDropTargetId(tool.id);
                    }
                  }}
                  onDragLeave={(e) => {
                    if (!e.currentTarget.contains(e.relatedTarget as Node)) {
                      if (coreToolDropTargetId === tool.id) setCoreToolDropTargetId(null);
                    }
                  }}
                  onDrop={(e) => {
                    const sourceId = draggedCoreToolId || e.dataTransfer.getData('application/x-netsec-coretool');
                    if (!sourceId) return;
                    e.preventDefault();
                    e.stopPropagation();
                    handleReorderCoreToolCard(sourceId, tool.id);
                    setDraggedCoreToolId(null);
                    setCoreToolDropTargetId(null);
                  }}
                  onDragEnd={(e) => {
                    e.stopPropagation();
                    setDraggedCoreToolId(null);
                    setCoreToolDropTargetId(null);
                  }}
                  onClick={() => setActiveTab(tool.id)}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setActiveTab(tool.id);
                    }
                  }}
                  className={cn(
                    "group bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-6 rounded-2xl hover:border-emerald-500/50 transition-all duration-200 text-left relative overflow-hidden cursor-pointer",
                    isCardDragging && "opacity-45 ring-2 ring-emerald-500 scale-[0.98]",
                    isCardDropTarget && "border-emerald-500 ring-2 ring-emerald-500/40 bg-emerald-500/5"
                  )}
                >
                  <div
                    title="Drag card to reorder shortcut"
                    className="absolute top-3 right-3 p-1 rounded-md text-zinc-400 opacity-50 group-hover:opacity-100 hover:text-emerald-500 cursor-grab active:cursor-grabbing"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <GripVertical size={14} />
                  </div>
                  <div className="flex items-start gap-4 pr-6">
                    <div className={cn("p-3 rounded-xl transition-colors duration-300", tool.bg)}>
                      <Icon size={24} className={tool.color} />
                    </div>
                    <div className="flex-1">
                      <h4 className="font-semibold text-base mb-1 group-hover:text-emerald-600 dark:group-hover:text-emerald-400 transition-colors flex items-center justify-between">
                        {tool.name}
                        <ArrowRight size={18} className="opacity-0 group-hover:opacity-100 transition-opacity transform group-hover:translate-x-1" />
                      </h4>
                      <p className="text-sm text-zinc-500 dark:text-zinc-400">{tool.desc}</p>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        );
      default:
        return null;
    }
  };

  return (
    <div className="flex h-screen bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 font-sans">
      {/* Sidebar */}
      <div className="w-64 bg-white dark:bg-zinc-900 border-r border-zinc-200 dark:border-zinc-800 flex flex-col shrink-0">
        <div className="p-5 flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800">
          <div className="flex items-center gap-3">
            <div className="p-2 bg-emerald-500/10 rounded-lg text-emerald-600 dark:text-emerald-500">
              <Shield size={22} />
            </div>
            <h1 className="font-semibold text-lg tracking-tight">NetSec Tool</h1>
          </div>
          <button
            onClick={() => setIsCustomizerOpen(true)}
            className="p-1.5 text-zinc-400 hover:text-emerald-500 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-lg transition-colors"
            title="Customize Sidebar Menu & Dashboard Services"
          >
            <Sliders size={18} />
          </button>
        </div>
        
        <nav className="flex-1 p-3 space-y-5 overflow-y-auto custom-scrollbar">
          {categories.map((cat) => {
            const categoryTabs = filteredTabs.filter(t => t.category === cat);
            if (categoryTabs.length === 0) return null;

            // Dedicated standalone menu block for Security Monitoring Service
            if (cat === 'Security Monitoring Service') {
              const secmonItems: Array<{
                id: 'asset_monitor' | 'ports' | 'alerts';
                label: string;
                icon: React.ComponentType<{ size?: number; className?: string }>;
                testId?: string;
                showThreatCount?: boolean;
              }> = [
                { id: 'asset_monitor', label: 'Target & Port Monitor', icon: Crosshair, testId: 'sidebar-tab-secmon' },
                { id: 'ports', label: 'Port Matrix & Scope', icon: Server, testId: 'sidebar-secmon-ports' },
                { id: 'alerts', label: 'Live Threat Alerts', icon: ShieldAlert, testId: 'sidebar-secmon-alerts', showThreatCount: true },
              ];

              return (
                <div
                  key={cat}
                  data-testid="sidebar-secmon-menu"
                  className="py-3 border-y border-zinc-200 dark:border-zinc-800 space-y-1.5"
                >
                  <div className="px-2.5 flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <Activity size={13} className="text-emerald-600 dark:text-emerald-400 shrink-0" />
                      <span className="text-[11px] font-semibold tracking-tight text-zinc-800 dark:text-zinc-200 truncate">
                        Security Monitoring Service
                      </span>
                    </div>
                    <span
                      className={clsx(
                        'text-[10px] font-mono tabular-nums shrink-0',
                        isMonitoring && isSseConnected
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : 'text-zinc-400 dark:text-zinc-500'
                      )}
                    >
                      {isMonitoring && isSseConnected ? 'Live' : 'Standby'}
                    </span>
                  </div>

                  <div className="space-y-0.5">
                    {secmonItems.map((item) => {
                      const ItemIcon = item.icon;
                      const isCurrent = activeTab === 'secmon' && secmonActiveSection === item.id;
                      return (
                        <button
                          key={item.id}
                          data-testid={item.testId}
                          onClick={() => navigateToSecmonSection(item.id)}
                          className={cn(
                            'w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-xs font-medium transition-all duration-150 text-left',
                            isCurrent
                              ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-400 font-semibold'
                              : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800/60 hover:text-zinc-900 dark:hover:text-zinc-100'
                          )}
                        >
                          <ItemIcon size={15} className="shrink-0" />
                          <span className="truncate flex-1 whitespace-nowrap">{item.label}</span>
                          {item.showThreatCount && totalUnacknowledgedThreats > 0 && (
                            <span
                              data-testid="secmon-tab-badge"
                              aria-label={`${totalUnacknowledgedThreats} unacknowledged threat${totalUnacknowledgedThreats === 1 ? '' : 's'}`}
                              title={`${totalUnacknowledgedThreats} unacknowledged threat${totalUnacknowledgedThreats === 1 ? '' : 's'} (${unacknowledgedCount} live stream, ${unackLiveFeedCount} live threat feed)`}
                              className={cn(
                                'ml-auto inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md text-[10px] font-mono font-bold border tabular-nums shrink-0 whitespace-nowrap transition-colors',
                                highestUnackSeverity === 'Critical'
                                  ? 'bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/35'
                                  : highestUnackSeverity === 'High'
                                  ? 'bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/35'
                                  : 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/35'
                              )}
                            >
                              {totalUnacknowledgedThreats > 99 ? '99+' : totalUnacknowledgedThreats}
                            </span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>
              );
            }

            return (
              <div key={cat} className="space-y-1">
                <div className="px-2.5 py-1 text-[10px] font-bold tracking-wider text-zinc-400 dark:text-zinc-500 uppercase">
                  {cat}
                </div>
                {categoryTabs.map((tab) => {
                  const Icon = tab.icon;
                  return (
                    <button
                      key={tab.id}
                      data-testid={`sidebar-tab-${tab.id}`}
                      onClick={() => {
                        if (tab.id === 'dashboard') {
                          markDashboardEventsSeen();
                        }
                        setActiveTab(tab.id);
                      }}
                      className={cn(
                        "w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-xs font-medium transition-all duration-200 text-left",
                        activeTab === tab.id 
                          ? "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 font-semibold" 
                          : "text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800/60 hover:text-zinc-900 dark:hover:text-zinc-100"
                      )}
                    >
                      <Icon size={16} className="shrink-0" />
                      <span className="truncate flex-1">{tab.name}</span>
                      {tab.id === 'dashboard' && newEventsSinceLastAccessCount > 0 && (
                        <span
                          data-testid="dashboard-new-events-badge"
                          aria-label={`${newEventsSinceLastAccessCount} new security event${newEventsSinceLastAccessCount === 1 ? '' : 's'} since last access`}
                          title={`${newEventsSinceLastAccessCount} new security event${newEventsSinceLastAccessCount === 1 ? '' : 's'} since last access (${new Date(lastAccessedAtMs).toLocaleTimeString([], { hour12: false })}) — click Dashboard Overview to mark as seen`}
                          className={cn(
                            "ml-auto inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md text-[10px] font-mono font-semibold border tabular-nums shrink-0 whitespace-nowrap transition-colors",
                            highestNewEventSeverity === 'Critical'
                              ? "bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/35"
                              : highestNewEventSeverity === 'High'
                              ? "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/35"
                              : "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/35"
                          )}
                        >
                          {isSseConnected && (
                            <span
                              aria-hidden="true"
                              className={cn(
                                "w-1.5 h-1.5 rounded-full shrink-0",
                                highestNewEventSeverity === 'Critical'
                                  ? "bg-red-500"
                                  : highestNewEventSeverity === 'High'
                                  ? "bg-amber-500"
                                  : "bg-emerald-500"
                              )}
                            />
                          )}
                          {newEventsSinceLastAccessCount > 99 ? '99+' : newEventsSinceLastAccessCount}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            );
          })}
        </nav>

        {/* Sidebar Footer Customization Button */}
        <div className="p-3 border-t border-zinc-200 dark:border-zinc-800">
          <button
            onClick={() => setIsCustomizerOpen(true)}
            className="w-full px-3 py-2 bg-zinc-100 dark:bg-zinc-800/80 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-xl text-xs font-semibold flex items-center justify-center gap-2 transition-colors border border-zinc-200 dark:border-zinc-700/60"
          >
            <Sliders size={14} /> Customize Menu & Layout
          </button>
        </div>
      </div>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        <header className="h-16 border-b border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/50 flex items-center justify-between px-8 gap-4">
          <h2 className="text-lg font-medium text-zinc-800 dark:text-zinc-200 shrink-0">
            {tabs.find(t => t.id === activeTab)?.name}
          </h2>

          <GlobalHeaderSearch
            tabs={filteredTabs}
            onSelectTab={(tabId, target) => {
              if (target) setGlobalTarget(target);
              setActiveTab(tabId);
            }}
          />

          <div className="flex items-center gap-2 shrink-0">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (quickInspectInput.trim()) {
                  inspectIp(quickInspectInput.trim(), 'Header Quick IP Inspect');
                  setQuickInspectInput('');
                }
              }}
              className="hidden xl:flex items-center gap-1 bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-2 py-1 focus-within:border-emerald-500/50 transition-colors"
            >
              <Crosshair size={13} className="text-emerald-500 shrink-0" />
              <input
                type="text"
                value={quickInspectInput}
                onChange={(e) => setQuickInspectInput(e.target.value)}
                placeholder="Quick inspect IP..."
                aria-label="Quick inspect IP address"
                className="w-32 bg-transparent text-xs font-mono text-zinc-800 dark:text-zinc-200 placeholder:text-zinc-400 focus:outline-none"
              />
              <button
                type="submit"
                className="px-1.5 py-0.5 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white text-[10px] font-semibold transition-colors"
              >
                Go
              </button>
            </form>

            <button
              type="button"
              onClick={() => (socUser ? setActiveTab('soccases') : openAuthModal())}
              className={cn(
                'px-3 py-1.5 rounded-xl border text-xs font-semibold inline-flex items-center gap-1.5 transition-colors',
                socUser
                  ? 'bg-emerald-500/12 border-emerald-500/35 text-emerald-700 dark:text-emerald-300'
                  : !socAuthStatus.initialized
                  ? 'bg-amber-500/12 border-amber-500/35 text-amber-700 dark:text-amber-300'
                  : 'bg-zinc-100 dark:bg-zinc-800 border-zinc-200 dark:border-zinc-700 text-zinc-700 dark:text-zinc-200'
              )}
              title="SOC Operator Authentication & Access Control"
            >
              {socAuthStatus.protectionEnabled ? <Lock size={13} /> : <Unlock size={13} />}
              {socUser
                ? `${socUser.username} (${socUser.role})`
                : !socAuthStatus.initialized
                ? 'Claim Admin'
                : 'SOC Sign In'}
            </button>

            <button
              onClick={toggleTheme}
              className="p-2 text-zinc-500 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-lg transition-colors shrink-0"
              title={isDark ? "Switch to Light Mode" : "Switch to Dark Mode"}
            >
              {isDark ? <Sun size={20} /> : <Moon size={20} />}
            </button>
          </div>
        </header>
        
        <main className="flex-1 overflow-y-auto p-8">
          <div className="max-w-5xl mx-auto">
            {activeTab === 'dashboard' && (
              <div className="space-y-8">
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-8 relative flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                  <div className="absolute inset-0 overflow-hidden rounded-3xl pointer-events-none">
                    <div className="absolute top-0 right-0 w-64 h-64 bg-emerald-500/5 blur-3xl rounded-full -mr-20 -mt-20"></div>
                  </div>

                  <div className="relative z-10">
                    <h3 className="text-2xl font-semibold mb-2">Security Dashboard</h3>
                    <p className="text-zinc-500 dark:text-zinc-400 max-w-2xl text-sm">
                      Drag any widget&apos;s top grip bar (or switch to Compact Reorder mode) to rearrange your workspace layout. Changes are saved automatically.
                    </p>
                  </div>

                  <div className="relative z-20 flex flex-wrap items-center gap-2.5 shrink-0">
                    <DashboardQuickActions onResultPanel={setQuickActionPanel} />

                    {isCustomWidgetOrder && (
                      <button
                        type="button"
                        onClick={handleResetWidgetOrderOnly}
                        className="px-3.5 py-2.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition-colors border border-zinc-200 dark:border-zinc-700"
                        title="Restore default widget order"
                      >
                        <RotateCcw size={14} /> Reset Order
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() => setIsCompactReorder(prev => !prev)}
                      className={cn(
                        "px-4 py-2.5 rounded-xl text-xs font-bold flex items-center gap-2 transition-all border",
                        isCompactReorder
                          ? "bg-amber-500 hover:bg-amber-400 text-zinc-950 border-amber-400 shadow-md"
                          : "bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 border-zinc-200 dark:border-zinc-700"
                      )}
                    >
                      {isCompactReorder ? <Check size={15} /> : <ArrowUpDown size={15} />}
                      {isCompactReorder ? 'Done Reordering' : 'Reorder Widgets'}
                    </button>

                    <button
                      type="button"
                      onClick={() => setIsCustomizerOpen(true)}
                      className="px-4 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-xl text-xs font-bold flex items-center gap-2 shadow-md transition-all"
                    >
                      <Sliders size={15} /> Add / Remove Services
                    </button>
                  </div>
                </div>

                {quickActionPanel && (
                  <QuickActionResultPanel
                    panel={quickActionPanel}
                    onClose={() => setQuickActionPanel(null)}
                    onNavigateTab={setActiveTab}
                  />
                )}

                {isCompactReorder && orderedEnabledWidgets.length > 0 && (
                  <div className="bg-amber-500/10 border border-amber-500/30 rounded-2xl px-4 py-3 flex items-center justify-between gap-4 text-xs text-amber-700 dark:text-amber-300">
                    <div className="flex items-center gap-2">
                      <ArrowUpDown size={15} className="shrink-0" />
                      <span>
                        <strong>Compact Reorder Mode active:</strong> Drag and drop any widget card below to set your preferred Dashboard order.
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => setIsCompactReorder(false)}
                      className="px-3 py-1 bg-amber-500 text-zinc-950 font-bold rounded-lg shrink-0 hover:bg-amber-400 transition-colors"
                    >
                      Done
                    </button>
                  </div>
                )}

                {orderedEnabledWidgets.length === 0 ? (
                  <div className="bg-white dark:bg-zinc-900 border border-dashed border-zinc-300 dark:border-zinc-700 rounded-3xl p-10 text-center space-y-4">
                    <LayoutDashboard size={32} className="mx-auto text-zinc-400" />
                    <div>
                      <h4 className="font-semibold text-base text-zinc-800 dark:text-zinc-200">
                        No Dashboard Widgets Active
                      </h4>
                      <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1">
                        All widgets are currently hidden. Enable widgets or restore the default layout to customize your workspace.
                      </p>
                    </div>
                    <div className="flex items-center justify-center gap-3">
                      <button
                        type="button"
                        onClick={handleResetWidgets}
                        className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white rounded-xl text-xs font-bold transition-colors"
                      >
                        Restore Default Widgets
                      </button>
                      <button
                        type="button"
                        onClick={() => setIsCustomizerOpen(true)}
                        className="px-4 py-2 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 rounded-xl text-xs font-semibold transition-colors"
                      >
                        Open Widget Manager
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className={isCompactReorder ? 'space-y-3' : 'space-y-6'}>
                    {orderedEnabledWidgets.map((widget, idx) => (
                      <DashboardWidgetFrame
                        key={widget.id}
                        widgetId={widget.id}
                        title={widget.name}
                        description={widget.description}
                        category={widget.category}
                        index={idx}
                        total={orderedEnabledWidgets.length}
                        isCompactReorder={isCompactReorder}
                        isDragging={draggedWidgetId === widget.id}
                        dropPosition={widgetDropTarget?.id === widget.id ? widgetDropTarget.position : null}
                        onDragStart={handleWidgetDragStart}
                        onDragOver={handleWidgetDragOver}
                        onDragLeave={handleWidgetDragLeave}
                        onDrop={handleWidgetDrop}
                        onDragEnd={handleWidgetDragEnd}
                        onMoveUp={(id) => handleMoveVisibleWidget(id, -1)}
                        onMoveDown={(id) => handleMoveVisibleWidget(id, 1)}
                        onHide={handleToggleWidget}
                      >
                        {!isCompactReorder && renderDashboardWidgetContent(widget.id)}
                      </DashboardWidgetFrame>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* Customizer Modal */}
            <DashboardCustomizer
              allTabs={tabs}
              enabledTabIds={enabledTabIds}
              onToggleTab={handleToggleTab}
              onResetTabs={handleResetTabs}
              onSelectAllTabs={handleSelectAllTabs}
              enabledWidgetIds={enabledWidgetIds}
              widgetOrder={widgetOrder}
              onToggleWidget={handleToggleWidget}
              onReorderWidgets={handleReorderWidgets}
              onResetWidgets={handleResetWidgets}
              onSelectAllWidgets={handleSelectAllWidgets}
              isOpen={isCustomizerOpen}
              onClose={() => setIsCustomizerOpen(false)}
            />

            {/* Direct Tool / Service Views */}
            {activeTab === 'metadefender' && <MetaDefenderSandbox initialTarget={globalTarget} />}
            {activeTab === 'secmon' && (
              <SecurityMonitoringService
                onSendToSoarSandbox={(payload) => {
                  setPendingSandboxPayload(payload);
                  setActiveTab('soarhub');
                }}
                onNavigateTab={setActiveTab}
              />
            )}
            {activeTab === 'syslogsiem' && (
              <SyslogSiemView
                onPivotTool={(tool, target) => {
                  if (target) setGlobalTarget(target);
                  setActiveTab(tool);
                }}
              />
            )}
            {activeTab === 'soccases' && <SocCasesGovernanceView />}
            {activeTab === 'soarhub' && (
              <SoarDefenseHubView
                incomingSandboxPayload={pendingSandboxPayload}
                onConsumeIncomingSandboxPayload={() => setPendingSandboxPayload(null)}
              />
            )}
            {activeTab === 'threathistory' && <ThreatHistoryView />}
            {activeTab === 'networkmap' && (
              <NetworkMap 
                onScanAction={(tool, target) => {
                  setGlobalTarget(target);
                  setActiveTab(tool);
                }}
              />
            )}
            {activeTab === 'reportgen' && <SecurityReportGenerator />}
            {activeTab === 'dns' && <DnsLookup />}
            {activeTab === 'ping' && <PingTool initialTarget={globalTarget} />}
            {activeTab === 'portscan' && <PortScanner initialTarget={globalTarget} />}
            {activeTab === 'nmap' && <NmapScanner initialTarget={globalTarget} />}
            {activeTab === 'zmap' && <ZmapScanner initialTarget={globalTarget} />}
            {activeTab === 'nettools' && <NetworkTools />}
            {activeTab === 'webanalysis' && <WebAnalysis />}
            {activeTab === 'smtp' && <SmtpTester />}
            {activeTab === 'emailtest' && <EmailTester />}
            {activeTab === 'webshell' && <WebshellScanner />}
            {activeTab === 'vulnscan' && <VulnerabilityScanner />}
            {activeTab === 'metasploit' && <MetasploitWorkspace />}
            {activeTab === 'iocdb' && (
              <IocDatabaseView
                initialTarget={globalTarget}
                onPivotTool={(tool, target) => {
                  setGlobalTarget(target);
                  setActiveTab(tool);
                }}
              />
            )}
            {activeTab === 'threatgeomap' && (
              <GlobalThreatOriginMap
                onPivotTool={(tool, target) => {
                  setGlobalTarget(target);
                  setActiveTab(tool);
                }}
              />
            )}
            {activeTab === 'threatintel' && <ThreatIntelligence />}
            {activeTab === 'osint' && <OsintHub initialTarget={globalTarget} />}
            {activeTab === 'pcap' && <PcapAnalyzer />}
            {activeTab === 'fingerprint' && <BrowserFingerprint />}
            {activeTab === 'ipcalc' && <IpCalculator initialTarget={globalTarget} />}
            {activeTab === 'wpscan' && <WpScanner />}
            {activeTab === 'cve' && <CveSearch />}
            {activeTab === 'password' && <PasswordGenerator />}
            {activeTab === 'settings' && (
              <SettingsView 
                tabs={tabs} 
                coreTools={coreTools}
                tabOrder={tabOrder.length > 0 ? tabOrder : tabs.map(t => t.id)}
                coreToolsOrder={coreToolsOrder.length > 0 ? coreToolsOrder : coreTools.map(t => t.id)}
                setTabOrder={setTabOrder}
                setCoreToolsOrder={setCoreToolsOrder}
                isDark={isDark}
                enabledTabIds={enabledTabIds}
                enabledWidgetIds={enabledWidgetIds}
                widgetOrder={widgetOrder}
                allWidgets={ALL_DASHBOARD_WIDGETS}
                onRestoreConfig={handleRestoreConfig}
              />
            )}
          </div>
        </main>
      </div>
    </div>
  );
}

