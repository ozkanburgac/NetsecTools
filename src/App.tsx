import React, { useState, useEffect, useMemo } from 'react';
import {
  Activity,
  Globe,
  Search,
  Server,
  Database,
  Terminal,
  Wrench,
  Calculator,
  ShieldCheck,
  Key,
  LayoutDashboard,
  ArrowRight,
  Settings as SettingsIcon,
  Mail,
  Fingerprint as FingerprintIcon,
  ShieldAlert,
  Radar,
  FileText,
  Sliders,
  ArrowUpDown,
  Check,
  RotateCcw,
  GripVertical,
  MapPin,
  Radio,
  Briefcase,
  Zap,
  Columns2,
  Maximize2,
  Minimize2,
  Crosshair,
  Code2,
  Container,
  Flame,
  Building2,
  Plus,
  X,
  Repeat,
  Grid3X3,
} from 'lucide-react';
import { clsx } from 'clsx';
import { twMerge } from 'tailwind-merge';

import { ToastProvider } from './components/Toast';
import DnsLookup from './components/DnsLookup';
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
import SmtpTester, { type SmtpTesterTabId } from './components/SmtpTester';
import PcapAnalyzer from './components/PcapAnalyzer';
import BrowserFingerprint from './components/BrowserFingerprint';
import NetworkMap from './components/NetworkMap';
import WebshellScanner from './components/WebshellScanner';
import VulnerabilityScanner from './components/VulnerabilityScanner';
import ThreatIntelligence from './components/ThreatIntelligence';
import OsintHub from './components/OsintHub';
import GlobalThreatOriginMap from './components/GlobalThreatOriginMap';
import SecurityReportGenerator from './components/SecurityReportGenerator';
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
import {
  CorporateGovernanceBar,
  WorkspaceSidebar,
  WorkspaceTopBar,
  TopNavRibbon,
  type CustomizerSection,
  type NavTabDefinition,
} from './components/WorkspaceNavigation';
import CorporateExecutiveStrip from './components/CorporateExecutiveStrip';
import ComplianceRiskCenterView from './components/ComplianceRiskCenterView';
import BreachAttackSimView from './components/BreachAttackSimView';
import DetectionStudioView from './components/DetectionStudioView';
import EnterpriseCmdbView from './components/EnterpriseCmdbView';
import DockerPostureInspectorView from './components/DockerPostureInspectorView';
import HoneypotCanaryView from './components/HoneypotCanaryView';
import MultiTenantPortalView from './components/MultiTenantPortalView';
import GlobalAlertDrawer, { useGlobalAlertFeed } from './components/GlobalAlertDrawer';
import GlobalCommandPalette from './components/GlobalCommandPalette';
import UnifiedSchedulerDrawer from './components/UnifiedSchedulerDrawer';
import ExecutivePostureReportModal from './components/ExecutivePostureReportModal';
import DashboardPostureDriftWidget from './components/DashboardPostureDriftWidget';
import TargetDossierDrawer from './components/TargetDossierDrawer';
import AttackSurfaceMatrixView from './components/AttackSurfaceMatrixView';
import {
  useWorkspaceNavigation,
  MINIMAL_WIDGET_IDS,
  type WorkspacePreset,
} from './hooks/useWorkspaceNavigation';
import { SecurityMonitorProvider, useSecurityMonitor } from './context/SecurityMonitorContext';
import { SocAuthProvider, useSocAuth } from './context/SocAuthContext';
import { IpInspectProvider, useIpInspect } from './context/IpInspectContext';
import { TenantProvider } from './context/TenantContext';
import type { NetSecConfigBackup } from './utils/configBackup';

export function cn(...inputs: (string | undefined | null | false)[]) {
  return twMerge(clsx(inputs));
}

export default function App() {
  const [activeTab, setActiveTab] = useState('dashboard');

  return (
    <ToastProvider>
      <SocAuthProvider>
        <TenantProvider>
          <SecurityMonitorProvider onNavigateToSecmon={() => setActiveTab('secmon')}>
            <IpInspectProvider onNavigateTab={setActiveTab}>
              <AppContent activeTab={activeTab} setActiveTab={setActiveTab} />
            </IpInspectProvider>
          </SecurityMonitorProvider>
        </TenantProvider>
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
  const [isCommandPaletteOpen, setIsCommandPaletteOpen] = useState(false);
  const [isSchedulerOpen, setIsSchedulerOpen] = useState(false);
  const [isExecReportOpen, setIsExecReportOpen] = useState(false);
  const [dossierState, setDossierState] = useState<{ isOpen: boolean; target: string | null }>({
    isOpen: false,
    target: null,
  });
  const [smtpInitialTab, setSmtpInitialTab] = useState<SmtpTesterTabId | undefined>(undefined);
  const [smtpPostureSubView, setSmtpPostureSubView] = useState<'audit' | 'watchlist'>('audit');
  const [isAddingView, setIsAddingView] = useState(false);
  const [newViewName, setNewViewName] = useState('');

  // Global Cmd+K / Ctrl+K shortcut for Command Palette
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setIsCommandPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);
  const [secmonActiveSection, setSecmonActiveSection] = useState<'asset_monitor' | 'ping_monitor' | 'threat_timeline' | 'ports' | 'alerts'>('asset_monitor');
  const [isDark, setIsDark] = useState(true);
  const [tabOrder, setTabOrder] = useState<string[]>([]);
  const [coreToolsOrder, setCoreToolsOrder] = useState<string[]>([]);

  const [isCustomizerOpen, setIsCustomizerOpen] = useState(false);
  const [customizerSection, setCustomizerSection] = useState<CustomizerSection>('appearance');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [quickActionPanel, setQuickActionPanel] = useState<QuickActionPanelData | null>(null);
  const [pendingSandboxPayload, setPendingSandboxPayload] = useState<IncomingSandboxPayload | null>(null);
  const [isAlertDrawerOpen, setIsAlertDrawerOpen] = useState(false);
  const globalAlertFeed = useGlobalAlertFeed(25000);

  const workspaceNav = useWorkspaceNavigation();

  const openCustomizer = (section: CustomizerSection = 'appearance') => {
    setCustomizerSection(section);
    setIsCustomizerOpen(true);
  };

  const navigateToSecmonSection = (section: 'asset_monitor' | 'ping_monitor' | 'threat_timeline' | 'ports' | 'alerts') => {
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
          const migratedCompliance = localStorage.getItem('netsec_migrated_compliance_v1');
          if (!migratedCompliance) {
            if (!next.includes('compliance')) next = [...next, 'compliance'];
            localStorage.setItem('netsec_migrated_compliance_v1', '1');
          }
          const migratedHybridModules = localStorage.getItem('netsec_migrated_hybrid_modules_v1');
          if (!migratedHybridModules) {
            for (const hybridId of ['bas', 'detectionstudio', 'cmdb', 'dockerposture', 'deception', 'tenantportal']) {
              if (!next.includes(hybridId)) next = [...next, hybridId];
            }
            localStorage.setItem('netsec_migrated_hybrid_modules_v1', '1');
          }
          const migratedEasm = localStorage.getItem('netsec_migrated_easm_v1');
          if (!migratedEasm) {
            if (!next.includes('easm')) next = [...next, 'easm'];
            localStorage.setItem('netsec_migrated_easm_v1', '1');
          }
          // Strip retired duplicate modules (Port Scanner & standalone Ping Monitor)
          next = next.filter((id) => id !== 'portscan' && id !== 'ping');
          localStorage.setItem('netsec_enabled_tabs', JSON.stringify(next));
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
    localStorage.setItem('netsec_migrated_compliance_v1', '1');
    localStorage.setItem('netsec_migrated_hybrid_modules_v1', '1');
    localStorage.setItem('netsec_migrated_easm_v1', '1');
    return [
      'dashboard', 'compliance', 'bas', 'detectionstudio', 'cmdb', 'dockerposture', 'deception', 'tenantportal',
      'metadefender', 'secmon', 'easm', 'syslogsiem', 'soccases', 'soarhub', 'threathistory', 'networkmap', 'reportgen',
      'iocdb', 'threatgeomap', 'fingerprint', 'dns', 'nmap', 'zmap',
      'nettools', 'webanalysis', 'smtp', 'emailtest', 'webshell', 'vulnscan', 'metasploit',
      'threatintel', 'osint', 'pcap', 'ipcalc', 'wpscan', 'cve', 'password', 'settings'
    ];
  });

  // Dashboard Enabled Services/Widgets State (Defaults to calm Minimalist 4-widget focus; all 11 toggleable in Design Studio)
  const [enabledWidgetIds, setEnabledWidgetIds] = useState<string[]>(() => {
    const migratedMinimal = localStorage.getItem('netsec_migrated_minimal_widgets_v1');
    if (!migratedMinimal) {
      localStorage.setItem('netsec_migrated_minimal_widgets_v1', '1');
      localStorage.setItem('netsec_enabled_widgets', JSON.stringify(MINIMAL_WIDGET_IDS));
      return [...MINIMAL_WIDGET_IDS];
    }
    const saved = localStorage.getItem('netsec_enabled_widgets');
    if (saved) {
      try {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) {
          const list = parsed.filter((id): id is string => typeof id === 'string');
          const migratedPosture = localStorage.getItem('netsec_migrated_posturedrift_widget_v1');
          if (!migratedPosture) {
            localStorage.setItem('netsec_migrated_posturedrift_widget_v1', '1');
            if (!list.includes('posturedrift')) {
              const next = ['posturedrift', ...list];
              localStorage.setItem('netsec_enabled_widgets', JSON.stringify(next));
              return next;
            }
          }
          return list;
        }
      } catch (e) {}
    }
    return [...MINIMAL_WIDGET_IDS];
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
      'dashboard', 'compliance', 'bas', 'detectionstudio', 'cmdb', 'dockerposture', 'deception', 'tenantportal',
      'metadefender', 'secmon', 'easm', 'syslogsiem', 'soccases', 'soarhub', 'threathistory', 'networkmap', 'reportgen',
      'iocdb', 'threatgeomap', 'fingerprint', 'dns', 'nmap', 'zmap',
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
      workspaceNav.updateDashboardViewWidgets(workspaceNav.activeDashboardViewId, next);
      return next;
    });
  };

  const handleSelectDashboardView = (viewId: string) => {
    const target = workspaceNav.dashboardViews.find((v) => v.id === viewId);
    if (!target) return;
    workspaceNav.setActiveDashboardViewId(viewId);
    setEnabledWidgetIds([...target.widgetIds]);
    localStorage.setItem('netsec_enabled_widgets', JSON.stringify(target.widgetIds));
    setActiveTab('dashboard');
  };

  const handleCreateDashboardView = (e: React.FormEvent) => {
    e.preventDefault();
    const created = workspaceNav.createDashboardView(newViewName, enabledWidgetIds);
    if (created) {
      setNewViewName('');
      setIsAddingView(false);
    }
  };

  const handleReorderWidgets = (nextOrder: string[]) => {
    setWidgetOrder(nextOrder);
    localStorage.setItem('netsec_widget_order', JSON.stringify(nextOrder));
  };

  const handleSelectAllWidgets = () => {
    const allWidgetIds = ALL_DASHBOARD_WIDGETS.map(w => w.id);
    setEnabledWidgetIds(allWidgetIds);
    localStorage.setItem('netsec_enabled_widgets', JSON.stringify(allWidgetIds));
    workspaceNav.updateDashboardViewWidgets(workspaceNav.activeDashboardViewId, allWidgetIds);
  };

  const handleApplyMinimalWidgets = (ids: string[] = MINIMAL_WIDGET_IDS) => {
    setEnabledWidgetIds(ids);
    localStorage.setItem('netsec_enabled_widgets', JSON.stringify(ids));
    workspaceNav.updateDashboardViewWidgets(workspaceNav.activeDashboardViewId, ids);
  };

  const handleResetWidgets = () => {
    const defaultOrder = ALL_DASHBOARD_WIDGETS.map(w => w.id);
    setEnabledWidgetIds([...MINIMAL_WIDGET_IDS]);
    setWidgetOrder(defaultOrder);
    localStorage.setItem('netsec_enabled_widgets', JSON.stringify(MINIMAL_WIDGET_IDS));
    localStorage.setItem('netsec_widget_order', JSON.stringify(defaultOrder));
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
    // 1. Command & SOC
    { id: 'dashboard', name: 'Dashboard Overview', category: 'Command & SOC', icon: LayoutDashboard },
    { id: 'syslogsiem', name: 'SIEM Syslog Collector', category: 'Command & SOC', icon: Radio },
    { id: 'soccases', name: 'SOC Cases & Governance', category: 'Command & SOC', icon: Briefcase },
    { id: 'soarhub', name: 'SOAR & Defense Hub', category: 'Command & SOC', icon: Zap },
    { id: 'detectionstudio', name: 'Detection Engineering Studio', category: 'Command & SOC', icon: Code2 },
    { id: 'threathistory', name: 'SIEM Threat History', category: 'Command & SOC', icon: ShieldAlert },
    { id: 'compliance', name: 'Compliance & Risk Posture', category: 'Command & SOC', icon: ShieldCheck },
    { id: 'reportgen', name: 'Security Report Generator', category: 'Command & SOC', icon: FileText },
    { id: 'tenantportal', name: 'Multi-Tenant Client Portal', category: 'Command & SOC', icon: Building2 },

    // 2. Email & Perimeter
    { id: 'smtp', name: 'SMTP & Email Security Suite', category: 'Email & Perimeter', icon: Mail },
    { id: 'webanalysis', name: 'Web Analysis', category: 'Email & Perimeter', icon: ShieldCheck },
    { id: 'vulnscan', name: 'Vulnerability Scanner', category: 'Email & Perimeter', icon: ShieldAlert },
    { id: 'webshell', name: 'Webshell File Scanner', category: 'Email & Perimeter', icon: ShieldAlert },
    { id: 'wpscan', name: 'WP Scanner', category: 'Email & Perimeter', icon: Search },
    { id: 'metadefender', name: 'CDR & File Sandbox', category: 'Email & Perimeter', icon: ShieldCheck },

    // 3. Security Monitoring Service (Integrated Ping + Nmap & ZMap Scanners + Attack Surface Matrix + Network Recon)
    { id: 'secmon', name: 'Security Monitoring Service', category: 'Security Monitoring Service', icon: Activity },
    { id: 'easm', name: 'Attack Surface & Exposure Matrix', category: 'Security Monitoring Service', icon: Grid3X3 },
    { id: 'nmap', name: 'Nmap Scanner', category: 'Security Monitoring Service', icon: Terminal },
    { id: 'zmap', name: 'ZMap Scanner', category: 'Security Monitoring Service', icon: Globe },
    { id: 'networkmap', name: 'Network Topology Map', category: 'Security Monitoring Service', icon: Globe },
    { id: 'dns', name: 'DNS Record Lookup', category: 'Security Monitoring Service', icon: Globe },
    { id: 'pcap', name: 'PCAP Analyzer', category: 'Security Monitoring Service', icon: Activity },
    { id: 'ipcalc', name: 'IP Calculator', category: 'Security Monitoring Service', icon: Calculator },
    { id: 'nettools', name: 'Network Tools', category: 'Security Monitoring Service', icon: Wrench },

    // 4. Threat Intel & Assets
    { id: 'iocdb', name: 'IOC Database', category: 'Threat Intel & Assets', icon: Database },
    { id: 'osint', name: 'OSINT Intelligence Hub', category: 'Threat Intel & Assets', icon: Radar },
    { id: 'threatintel', name: 'Threat Intelligence', category: 'Threat Intel & Assets', icon: ShieldCheck },
    { id: 'threatgeomap', name: 'Global Threat Origin Map', category: 'Threat Intel & Assets', icon: MapPin },
    { id: 'cve', name: 'CVE Search', category: 'Threat Intel & Assets', icon: Database },
    { id: 'cmdb', name: 'Enterprise CMDB Inventory', category: 'Threat Intel & Assets', icon: Server },
    { id: 'dockerposture', name: 'Docker & Host Posture', category: 'Threat Intel & Assets', icon: Container },
    { id: 'bas', name: 'Breach & Attack Simulation', category: 'Threat Intel & Assets', icon: Crosshair },
    { id: 'deception', name: 'Honeypot & Canary Tokens', category: 'Threat Intel & Assets', icon: Flame },
    { id: 'metasploit', name: 'Metasploit', category: 'Threat Intel & Assets', icon: Terminal },
    { id: 'fingerprint', name: 'Browser Fingerprint', category: 'Threat Intel & Assets', icon: FingerprintIcon },
    { id: 'password', name: 'Password Generator', category: 'Threat Intel & Assets', icon: Key },
    { id: 'settings', name: 'Settings', category: 'Threat Intel & Assets', icon: SettingsIcon },
  ];

  const resolvedTabs: NavTabDefinition[] = tabs.map((t) => ({
    ...t,
    defaultCategory: t.category,
    category: workspaceNav.tabCategoryOverrides[t.id] || t.category,
  }));

  const coreTools = [
    { id: 'metadefender', name: 'CDR & Sandbox (MetaDefender)', desc: 'Content Disarm & Reconstruction, 30+ Multi-AV engine scanning.', icon: ShieldCheck, color: 'text-emerald-500', bg: 'bg-emerald-500/10' },
    { id: 'osint', name: 'OSINT Intelligence Hub', desc: 'Perform multi-entity queries for IPs, domains, emails, usernames, and hashes.', icon: Radar, color: 'text-cyan-500', bg: 'bg-cyan-500/10' },
    { id: 'ipcalc', name: 'IP Calculator', desc: 'Calculate subnets, masks, and host ranges.', icon: Calculator, color: 'text-blue-500', bg: 'bg-blue-500/10' },
    { id: 'nmap', name: 'Nmap Scanner', desc: 'Perform advanced network discovery and security auditing.', icon: Terminal, color: 'text-emerald-600 dark:text-emerald-400', bg: 'bg-emerald-500/10' },
    { id: 'zmap', name: 'ZMap Scanner', desc: 'Fast single-port network scanner for Internet-wide surveys.', icon: Globe, color: 'text-indigo-500', bg: 'bg-indigo-500/10' },
    { id: 'webanalysis', name: 'Web Analysis', desc: 'Analyze security headers, SSL certs, and subdomains.', icon: ShieldCheck, color: 'text-violet-500', bg: 'bg-violet-500/10' },
    { id: 'pcap', name: 'PCAP Analyzer', desc: 'Analyze network traffic captures for security findings.', icon: Activity, color: 'text-rose-500', bg: 'bg-rose-500/10' },
    { id: 'password', name: 'Password Generator', desc: 'Generate cryptographically secure passwords.', icon: Key, color: 'text-amber-500', bg: 'bg-amber-500/10' },
  ];

  const filteredTabs = [...resolvedTabs]
    .filter(t => enabledTabIds.includes(t.id) || t.id === 'dashboard')
    .sort((a, b) => {
      if (tabOrder.length === 0) return 0;
      const indexA = tabOrder.indexOf(a.id);
      const indexB = tabOrder.indexOf(b.id);
      const posA = indexA === -1 ? 999 : indexA;
      const posB = indexB === -1 ? 999 : indexB;
      return posA - posB;
    });

  const handleReorderNavTab = (draggedId: string, targetId: string) => {
    if (draggedId === targetId) return;
    const baseIds = tabOrder.length > 0 ? tabOrder : tabs.map((t) => t.id);
    const fullIds = [
      ...baseIds.filter((id) => tabs.some((t) => t.id === id)),
      ...tabs.map((t) => t.id).filter((id) => !baseIds.includes(id)),
    ];
    const fromIdx = fullIds.indexOf(draggedId);
    const toIdx = fullIds.indexOf(targetId);
    if (fromIdx === -1 || toIdx === -1) return;
    const next = [...fullIds];
    const [moved] = next.splice(fromIdx, 1);
    next.splice(toIdx, 0, moved);
    setTabOrder(next);
    localStorage.setItem('tabOrder', JSON.stringify(next));
  };

  const handleApplyWorkspacePreset = (preset: WorkspacePreset) => {
    setEnabledTabIds(preset.enabledTabIds);
    localStorage.setItem('netsec_enabled_tabs', JSON.stringify(preset.enabledTabIds));
    workspaceNav.setPinnedTabIds(preset.pinnedTabIds);
    workspaceNav.setNavLayout(preset.navLayout);
    workspaceNav.setCanvasWidth(preset.canvasWidth);
    workspaceNav.setDashboardGrid(preset.dashboardGrid);
    if (!preset.enabledTabIds.includes(activeTab)) {
      setActiveTab('dashboard');
    }
  };

  const openTargetDossier = (target?: string | null) => {
    setDossierState({
      isOpen: true,
      target: target && target.trim() ? target.trim() : null,
    });
  };

  const handleSelectNavTab = (tabId: string) => {
    if (tabId === 'dossier') {
      openTargetDossier(globalTarget);
      return;
    }
    if (tabId.startsWith('dossier:')) {
      const target = tabId.slice('dossier:'.length).trim();
      openTargetDossier(target || globalTarget);
      return;
    }
    if (tabId === 'secmon_ping' || tabId === 'ping') {
      navigateToSecmonSection('ping_monitor');
      return;
    }
    if (tabId === 'portscan') {
      setActiveTab('nmap');
      return;
    }
    if (tabId === 'emailtest') {
      setSmtpInitialTab('inbox_auth');
      setActiveTab('smtp');
      return;
    }
    if (tabId === 'smtp:posture') {
      setSmtpInitialTab('posture');
      setSmtpPostureSubView('audit');
      setActiveTab('smtp');
      return;
    }
    if (tabId === 'smtp:watchlist') {
      setSmtpInitialTab('posture');
      setSmtpPostureSubView('watchlist');
      setActiveTab('smtp');
      return;
    }
    if (tabId === 'smtp:transport') {
      setSmtpInitialTab('transport_brand');
      setActiveTab('smtp');
      return;
    }
    if (tabId === 'dashboard') {
      markDashboardEventsSeen();
    }
    setActiveTab(tabId);
  };

  const handleReconPivotTool = (toolId: string, target?: string) => {
    if (toolId === 'dossier') {
      openTargetDossier(target || globalTarget);
      return;
    }
    if (target) setGlobalTarget(target);
    handleSelectNavTab(toolId);
  };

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
      case 'posturedrift':
        return (
          <DashboardPostureDriftWidget
            onOpenWatchlist={() => handleSelectNavTab('smtp:watchlist')}
            onOpenSocCases={() => handleSelectNavTab('soccases')}
            onOpenTransportAudit={() => handleSelectNavTab('smtp:transport')}
          />
        );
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
              handleSelectNavTab(tool);
            }}
          />
        );
      case 'reportgen':
        return <SecurityReportGenerator />;
      case 'secmon':
        return <SecurityMonitoringService initialPingTarget={globalTarget} onNavigateTab={handleSelectNavTab} />;
      case 'threathistory':
        return <ThreatHistoryView />;
      case 'coretools':
        return (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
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
                    "group bg-white dark:bg-[#11161f] border border-slate-200/90 dark:border-slate-800/90 p-5 rounded-xl hover:border-blue-500/50 transition-colors duration-150 text-left relative cursor-pointer flex flex-col justify-between gap-3",
                    isCardDragging && "opacity-45 ring-2 ring-blue-500 scale-[0.98]",
                    isCardDropTarget && "border-blue-500 ring-2 ring-blue-500/40 bg-blue-500/5"
                  )}
                >
                  <div
                    title="Drag card to reorder shortcut"
                    className="absolute top-3 right-3 p-1 rounded-md text-slate-400 opacity-0 group-hover:opacity-100 hover:text-blue-500 cursor-grab active:cursor-grabbing transition-opacity"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <GripVertical size={14} />
                  </div>
                  <div className="flex items-start gap-3.5 pr-5">
                    <div className={cn("p-2.5 rounded-lg shrink-0", tool.bg)}>
                      <Icon size={20} className={tool.color} />
                    </div>
                    <div className="flex-1 min-w-0">
                      <h4 className="font-semibold text-sm text-slate-900 dark:text-slate-100 group-hover:text-blue-600 dark:group-hover:text-blue-400 transition-colors flex items-center justify-between gap-1">
                        <span className="truncate">{tool.name}</span>
                        <ArrowRight size={15} className="shrink-0 opacity-0 group-hover:opacity-100 transition-opacity" />
                      </h4>
                      <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 leading-relaxed">
                        {tool.desc}
                      </p>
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

  const activeTabMeta = resolvedTabs.find((t) => t.id === activeTab);

  const canvasContainerClass =
    workspaceNav.canvasWidth === 'full'
      ? 'w-full max-w-none'
      : workspaceNav.canvasWidth === 'focused'
      ? 'max-w-6xl mx-auto'
      : 'max-w-[1480px] mx-auto';

  const quickJumpTabs = workspaceNav.pinnedTabIds
    .filter((id) => id !== 'dashboard')
    .map((id) => filteredTabs.find((t) => t.id === id))
    .filter((t): t is NavTabDefinition => Boolean(t))
    .slice(0, 6);

  const secmonBadgeState = {
    isMonitoring,
    isSseConnected,
    unacknowledgedCount,
    unackLiveFeedCount,
    totalUnacknowledgedThreats,
    highestUnackSeverity,
    lastAccessedAtMs,
    newEventsSinceLastAccessCount,
    highestNewEventSeverity,
  };

  return (
    <div className="flex flex-col h-screen ui-canvas-bg text-slate-900 dark:text-slate-100 font-sans overflow-hidden">
      {/* Enterprise Classification & Environment Governance Strip */}
      <CorporateGovernanceBar
        profile={workspaceNav.corporateProfile}
        socUser={socUser}
        onEditProfile={() => openCustomizer('corporate')}
      />

      <div className="flex flex-1 min-h-0 overflow-hidden">
        {/* Adaptive Left Navigation (Expanded Resizable Sidebar / Compact Icon Rail / Mobile Drawer) */}
        <WorkspaceSidebar
          navLayout={workspaceNav.navLayout}
          uiDensity={workspaceNav.uiDensity}
          corporateProfile={workspaceNav.corporateProfile}
          sidebarWidth={workspaceNav.sidebarWidth}
          minimalMode={workspaceNav.designConfig.minimalMode}
          onResizeSidebar={workspaceNav.setSidebarWidth}
          onChangeNavLayout={workspaceNav.setNavLayout}
          tabs={filteredTabs}
          orderedCategories={workspaceNav.orderedCategories}
          customCategories={workspaceNav.customCategories}
          activeTab={activeTab}
          secmonActiveSection={secmonActiveSection}
          pinnedTabIds={workspaceNav.pinnedTabIds}
          collapsedCategories={workspaceNav.collapsedCategories}
          secmonState={secmonBadgeState}
          mobileOpen={mobileMenuOpen}
          onCloseMobile={() => setMobileMenuOpen(false)}
          onSelectTab={handleSelectNavTab}
          onNavigateSecmonSection={navigateToSecmonSection}
          onTogglePinTab={workspaceNav.togglePinTab}
          onToggleCategoryCollapse={workspaceNav.toggleCategoryCollapse}
          onExpandAllCategories={workspaceNav.expandAllCategories}
          onCollapseAllCategories={() =>
            workspaceNav.collapseAllCategories(workspaceNav.orderedCategories)
          }
          onReorderCategories={workspaceNav.reorderCategories}
          onReorderTab={handleReorderNavTab}
          onMoveTabToCategory={workspaceNav.assignTabCategory}
          onOpenCustomizer={openCustomizer}
        />

        {/* Main Content Shell */}
        <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
          <WorkspaceTopBar
            navLayout={workspaceNav.navLayout}
            canvasWidth={workspaceNav.canvasWidth}
            dashboardGrid={workspaceNav.dashboardGrid}
            uiDensity={workspaceNav.uiDensity}
            isDark={isDark}
            activeTabMeta={activeTabMeta}
            filteredTabs={filteredTabs}
            quickInspectInput={quickInspectInput}
            onQuickInspectInputChange={setQuickInspectInput}
            onSubmitQuickInspect={() => {
              if (quickInspectInput.trim()) {
                inspectIp(quickInspectInput.trim(), 'Header Quick IP Inspect');
                setQuickInspectInput('');
              }
            }}
            socAuthInitialized={socAuthStatus.initialized}
            socProtectionEnabled={socAuthStatus.protectionEnabled}
            socUser={socUser}
            onOpenSocAuthOrCases={() => (socUser ? setActiveTab('soccases') : openAuthModal())}
            onOpenMobileMenu={() => setMobileMenuOpen(true)}
            onSelectSearchTab={(tabId, target) => {
              if (tabId === 'dossier') {
                openTargetDossier(target);
                return;
              }
              if (target) setGlobalTarget(target);
              handleSelectNavTab(tabId);
            }}
            onChangeNavLayout={workspaceNav.setNavLayout}
            onChangeCanvasWidth={workspaceNav.setCanvasWidth}
            onChangeDashboardGrid={workspaceNav.setDashboardGrid}
            onChangeUiDensity={workspaceNav.setUiDensity}
            onToggleTheme={toggleTheme}
            onOpenCustomizer={openCustomizer}
            onGoHome={() => handleSelectNavTab('dashboard')}
            alertUnreadCount={globalAlertFeed.feed?.unreadCount ?? 0}
            alertCriticalCount={globalAlertFeed.feed?.criticalUnreadCount ?? 0}
            onOpenAlertDrawer={() => setIsAlertDrawerOpen(true)}
            onOpenCommandPalette={() => setIsCommandPaletteOpen(true)}
            onOpenDossier={() => openTargetDossier(globalTarget)}
          />

          {/* Secondary Horizontal Navigation Ribbon when Top Bar mode is active */}
          {workspaceNav.navLayout === 'topbar' && (
            <TopNavRibbon
              tabs={filteredTabs}
              orderedCategories={workspaceNav.orderedCategories}
              activeTab={activeTab}
              pinnedTabIds={workspaceNav.pinnedTabIds}
              secmonState={secmonBadgeState}
              onSelectTab={handleSelectNavTab}
              onNavigateSecmonSection={navigateToSecmonSection}
              onTogglePinTab={workspaceNav.togglePinTab}
              onOpenCustomizer={openCustomizer}
            />
          )}

          <main
            className={cn(
              'flex-1 overflow-y-auto custom-scrollbar',
              workspaceNav.uiDensity === 'compact'
                ? 'px-4 sm:px-5 py-4'
                : workspaceNav.uiDensity === 'airy'
                ? 'px-5 sm:px-8 lg:px-10 py-8'
                : 'px-4 sm:px-6 lg:px-8 py-6'
            )}
          >
            <div className={cn(canvasContainerClass, 'transition-[max-width] duration-200')}>
              {activeTab === 'dashboard' && (
                <div
                  className={
                    workspaceNav.uiDensity === 'compact'
                      ? 'space-y-4'
                      : workspaceNav.uiDensity === 'airy'
                      ? 'space-y-8'
                      : 'space-y-6'
                  }
                >
                  {/* Minimalist Multi-View Dashboard Tab Strip */}
                  <div
                    data-testid="dashboard-views-strip"
                    className="flex items-center justify-between gap-4 border-b border-slate-200/70 dark:border-slate-800/80 pb-2.5 flex-wrap"
                  >
                    <div className="flex items-center gap-1 flex-wrap">
                      {workspaceNav.dashboardViews.map((view) => {
                        const isActiveView = workspaceNav.activeDashboardViewId === view.id;
                        return (
                          <div key={view.id} className="inline-flex items-center group">
                            <button
                              type="button"
                              onClick={() => handleSelectDashboardView(view.id)}
                              className={cn(
                                'px-3 py-1.5 ui-radius-sm text-xs font-medium transition-colors whitespace-nowrap',
                                isActiveView
                                  ? 'ui-accent-soft font-semibold'
                                  : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100/70 dark:hover:bg-slate-800/50'
                              )}
                            >
                              {view.name}
                            </button>
                            {!view.builtIn && (
                              <button
                                type="button"
                                onClick={() => workspaceNav.deleteDashboardView(view.id)}
                                className="p-1 text-slate-400 hover:text-red-500 opacity-0 group-hover:opacity-100 transition-opacity"
                                title={`Delete "${view.name}" view`}
                                aria-label={`Delete ${view.name}`}
                              >
                                <X size={11} />
                              </button>
                            )}
                          </div>
                        );
                      })}

                      {isAddingView ? (
                        <form onSubmit={handleCreateDashboardView} className="inline-flex items-center gap-1 ml-1">
                          <input
                            autoFocus
                            value={newViewName}
                            onChange={(e) => setNewViewName(e.target.value)}
                            placeholder="View name..."
                            className="px-2.5 py-1 ui-radius-sm border border-slate-300 dark:border-slate-700 bg-transparent text-xs w-32 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                          />
                          <button
                            type="submit"
                            className="px-2 py-1 ui-radius-sm ui-accent-solid text-[11px] font-semibold"
                          >
                            Save
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              setIsAddingView(false);
                              setNewViewName('');
                            }}
                            className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                          >
                            <X size={12} />
                          </button>
                        </form>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setIsAddingView(true)}
                          className="ml-1 px-2.5 py-1.5 ui-radius-sm text-xs font-medium text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100/70 dark:hover:bg-slate-800/50 inline-flex items-center gap-1 transition-colors whitespace-nowrap"
                          title="Save current widgets as a new custom dashboard view"
                        >
                          <Plus size={12} />
                          <span>New View</span>
                        </button>
                      )}
                    </div>

                    <div className="flex items-center gap-3">
                      <button
                        type="button"
                        data-testid="dashboard-executive-report-btn"
                        onClick={() => setIsExecReportOpen(true)}
                        className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap"
                        title="Generate one-click Executive Security Posture PDF & HTML Report"
                      >
                        <FileText size={13} className="opacity-75" />
                        <span>Executive Report</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setIsSchedulerOpen(true)}
                        className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap"
                      >
                        <Repeat size={13} className="opacity-75" />
                        <span>Automated Jobs</span>
                      </button>
                    </div>
                  </div>

                  {/* Minimalist Security Overview & Live KPI Strip */}
                  <CorporateExecutiveStrip
                    corporateProfile={workspaceNav.corporateProfile}
                    showSlaBanner={workspaceNav.designConfig.showSlaBanner}
                    showQuickLaunch={workspaceNav.designConfig.showQuickLaunch}
                    onNavigateTab={handleSelectNavTab}
                    onOpenScheduler={() => setIsSchedulerOpen(true)}
                    quickActionsTriggerSlot={
                      <DashboardQuickActions onResultPanel={setQuickActionPanel} />
                    }
                    actionsSlot={
                      <button
                        type="button"
                        onClick={() => setIsCompactReorder((prev) => !prev)}
                        className={cn(
                          'px-3 py-1.5 ui-radius-sm text-xs font-medium flex items-center gap-1.5 transition-colors border whitespace-nowrap',
                          isCompactReorder
                            ? 'ui-accent-solid border-transparent'
                            : 'border-slate-200/90 dark:border-slate-800 bg-transparent hover:bg-slate-100/80 dark:hover:bg-slate-800/60 text-slate-700 dark:text-slate-200'
                        )}
                      >
                        {isCompactReorder ? <Check size={13} /> : <ArrowUpDown size={13} />}
                        <span>{isCompactReorder ? 'Done' : 'Edit Layout'}</span>
                      </button>
                    }
                    quickLaunchSlot={
                      quickJumpTabs.length > 0 ? (
                        <>
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <span className="text-[11px] font-medium text-slate-400 dark:text-slate-500 mr-1">
                              Pinned:
                            </span>
                            {quickJumpTabs.map((tab) => {
                              const Icon = tab.icon;
                              return (
                                <button
                                  key={`hero-jump-${tab.id}`}
                                  type="button"
                                  onClick={() => handleSelectNavTab(tab.id)}
                                  className="inline-flex items-center gap-1.5 px-2.5 py-1 ui-radius-sm bg-slate-100/80 dark:bg-slate-900/60 hover:bg-slate-200/70 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-300 text-xs font-medium transition-colors whitespace-nowrap"
                                >
                                  <Icon size={12} className="opacity-75" />
                                  <span>{tab.name}</span>
                                </button>
                              );
                            })}
                          </div>

                          <div className="hidden sm:flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                            <span className="tabular-nums">{orderedEnabledWidgets.length} widgets</span>
                          </div>
                        </>
                      ) : undefined
                    }
                  />

                {quickActionPanel && (
                  <QuickActionResultPanel
                    panel={quickActionPanel}
                    onClose={() => setQuickActionPanel(null)}
                    onNavigateTab={setActiveTab}
                  />
                )}

                {isCompactReorder && orderedEnabledWidgets.length > 0 && (
                  <div className="ui-surface-card px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-700 dark:text-slate-300">
                    <div className="flex items-center gap-2">
                      <ArrowUpDown size={14} className="ui-accent-text shrink-0" />
                      <span>
                        <strong>Layout Edit Mode:</strong> Drag rows to reorder, resize column widths, or toggle visibility.
                      </span>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      {isCustomWidgetOrder && (
                        <button
                          type="button"
                          onClick={handleResetWidgetOrderOnly}
                          className="px-2.5 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium inline-flex items-center gap-1"
                        >
                          <RotateCcw size={12} />
                          <span>Reset Order</span>
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => openCustomizer('widgets')}
                        className="px-2.5 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium"
                      >
                        Add Widgets
                      </button>
                      <button
                        type="button"
                        onClick={() => setIsCompactReorder(false)}
                        className="px-3 py-1 ui-accent-solid font-semibold ui-radius-sm transition-colors"
                      >
                        Done
                      </button>
                    </div>
                  </div>
                )}

                {orderedEnabledWidgets.length === 0 ? (
                  <div className="ui-surface-card border-dashed p-10 text-center space-y-4">
                    <LayoutDashboard size={28} className="mx-auto text-slate-400" />
                    <div>
                      <h4 className="font-semibold text-base text-slate-800 dark:text-slate-200">
                        Your Dashboard Canvas Is Clear
                      </h4>
                      <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                        Choose which live security modules you want visible on your overview.
                      </p>
                    </div>
                    <div className="flex items-center justify-center gap-3">
                      <button
                        type="button"
                        onClick={handleResetWidgets}
                        className="px-4 py-2 ui-accent-solid ui-radius-sm text-xs font-semibold transition-colors"
                      >
                        Load Minimal 4 Widgets
                      </button>
                      <button
                        type="button"
                        onClick={() => openCustomizer('widgets')}
                        className="px-4 py-2 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 ui-radius-sm text-xs font-semibold transition-colors"
                      >
                        Choose Widgets
                      </button>
                    </div>
                  </div>
                ) : (
                  <>
                    <div
                      className={
                        isCompactReorder
                          ? 'space-y-3'
                          : workspaceNav.dashboardGrid === 'expansive'
                          ? cn(
                              'grid grid-cols-1 xl:grid-cols-12 items-start',
                              workspaceNav.uiDensity === 'compact'
                                ? 'gap-4'
                                : workspaceNav.uiDensity === 'airy'
                                ? 'gap-7'
                                : 'gap-6'
                            )
                          : workspaceNav.uiDensity === 'compact'
                          ? 'space-y-4'
                          : workspaceNav.uiDensity === 'airy'
                          ? 'space-y-7'
                          : 'space-y-6'
                      }
                    >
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
                          showFrameHeader={workspaceNav.designConfig.showWidgetHeaders}
                          isDragging={draggedWidgetId === widget.id}
                          dropPosition={widgetDropTarget?.id === widget.id ? widgetDropTarget.position : null}
                          spanMode={workspaceNav.widgetSpans[widget.id] ?? 'full'}
                          showSpanToggle={workspaceNav.dashboardGrid === 'expansive'}
                          onToggleSpan={workspaceNav.toggleWidgetSpan}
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

                    {/* Subtle Progressive Disclosure Footer */}
                    {!isCompactReorder && (
                      <div className="pt-2 flex items-center justify-between gap-4 text-xs text-slate-400 dark:text-slate-500">
                        <span className="tabular-nums">
                          Showing {orderedEnabledWidgets.length} of {ALL_DASHBOARD_WIDGETS.length} dashboard widgets
                        </span>
                        <div className="flex items-center gap-3">
                          {orderedEnabledWidgets.length < ALL_DASHBOARD_WIDGETS.length && (
                            <button
                              type="button"
                              onClick={() => openCustomizer('widgets')}
                              className="hover:text-slate-800 dark:hover:text-slate-200 transition-colors"
                            >
                              Add more widgets
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => openCustomizer('appearance')}
                            className="ui-accent-text hover:underline font-medium"
                          >
                            Customize design
                          </button>
                        </div>
                      </div>
                    )}
                  </>
                )}
              </div>
            )}

            {/* Live Slide-Over Design & Workspace Studio */}
            <DashboardCustomizer
              allTabs={resolvedTabs}
              enabledTabIds={enabledTabIds}
              onToggleTab={handleToggleTab}
              onResetTabs={handleResetTabs}
              onSelectAllTabs={handleSelectAllTabs}
              enabledWidgetIds={enabledWidgetIds}
              widgetOrder={widgetOrder}
              widgetSpans={workspaceNav.widgetSpans}
              onToggleWidget={handleToggleWidget}
              onToggleWidgetSpan={workspaceNav.toggleWidgetSpan}
              onReorderWidgets={handleReorderWidgets}
              onResetWidgets={handleResetWidgets}
              onSelectAllWidgets={handleSelectAllWidgets}
              onApplyMinimalWidgets={handleApplyMinimalWidgets}
              navLayout={workspaceNav.navLayout}
              onChangeNavLayout={workspaceNav.setNavLayout}
              canvasWidth={workspaceNav.canvasWidth}
              onChangeCanvasWidth={workspaceNav.setCanvasWidth}
              dashboardGrid={workspaceNav.dashboardGrid}
              onChangeDashboardGrid={workspaceNav.setDashboardGrid}
              uiDensity={workspaceNav.uiDensity}
              onChangeUiDensity={workspaceNav.setUiDensity}
              corporateProfile={workspaceNav.corporateProfile}
              onUpdateCorporateProfile={workspaceNav.updateCorporateProfile}
              isDark={isDark}
              onToggleTheme={toggleTheme}
              designConfig={workspaceNav.designConfig}
              onUpdateDesignConfig={workspaceNav.updateDesignConfig}
              onApplyDesignPreset={workspaceNav.applyDesignPreset}
              savedCustomDesigns={workspaceNav.savedCustomDesigns}
              onSaveCustomDesign={workspaceNav.saveCustomDesign}
              onApplySavedCustomDesign={workspaceNav.applySavedCustomDesign}
              onDeleteCustomDesign={workspaceNav.deleteCustomDesign}
              pinnedTabIds={workspaceNav.pinnedTabIds}
              onTogglePinTab={workspaceNav.togglePinTab}
              orderedCategories={workspaceNav.orderedCategories}
              customCategories={workspaceNav.customCategories}
              onAddCustomCategory={workspaceNav.addCustomCategory}
              onDeleteCustomCategory={workspaceNav.deleteCustomCategory}
              onMoveCategoryOrder={workspaceNav.moveCategoryOrder}
              onAssignTabCategory={workspaceNav.assignTabCategory}
              onApplyPreset={handleApplyWorkspacePreset}
              onResetMenuStructure={workspaceNav.resetMenuStructure}
              initialSection={customizerSection}
              isOpen={isCustomizerOpen}
              onClose={() => setIsCustomizerOpen(false)}
            />

            {/* Direct Tool / Service Views */}
            {activeTab === 'compliance' && (
              <ComplianceRiskCenterView
                organizationName={workspaceNav.corporateProfile.organizationName}
                onNavigateTab={(tabId, target) => {
                  if (target) setGlobalTarget(target);
                  handleSelectNavTab(tabId);
                }}
              />
            )}
            {activeTab === 'bas' && <BreachAttackSimView onNavigateTab={handleSelectNavTab} />}
            {activeTab === 'detectionstudio' && <DetectionStudioView />}
            {activeTab === 'cmdb' && <EnterpriseCmdbView onNavigateTab={handleSelectNavTab} />}
            {activeTab === 'dockerposture' && <DockerPostureInspectorView />}
            {activeTab === 'deception' && <HoneypotCanaryView onNavigateTab={handleSelectNavTab} />}
            {activeTab === 'tenantportal' && <MultiTenantPortalView />}
            {activeTab === 'metadefender' && <MetaDefenderSandbox initialTarget={globalTarget} />}
            {activeTab === 'secmon' && (
              <SecurityMonitoringService
                initialPingTarget={globalTarget}
                onSendToSoarSandbox={(payload) => {
                  setPendingSandboxPayload(payload);
                  setActiveTab('soarhub');
                }}
                onNavigateTab={handleSelectNavTab}
                onPivotTool={handleReconPivotTool}
              />
            )}
            {activeTab === 'syslogsiem' && (
              <SyslogSiemView
                onPivotTool={(tool, target) => {
                  if (target) setGlobalTarget(target);
                  handleSelectNavTab(tool);
                }}
              />
            )}
            {activeTab === 'soccases' && (
              <SocCasesGovernanceView
                onNavigateTab={(tabId, target) => {
                  if (target) setGlobalTarget(target);
                  handleSelectNavTab(tabId);
                }}
              />
            )}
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
                  handleSelectNavTab(tool);
                }}
              />
            )}
            {activeTab === 'reportgen' && <SecurityReportGenerator />}
            {activeTab === 'dns' && <DnsLookup />}
            {activeTab === 'easm' && (
              <AttackSurfaceMatrixView onPivotTool={handleReconPivotTool} />
            )}
            {activeTab === 'nmap' && (
              <NmapScanner initialTarget={globalTarget} onPivotTool={handleReconPivotTool} />
            )}
            {activeTab === 'zmap' && (
              <ZmapScanner initialTarget={globalTarget} onPivotTool={handleReconPivotTool} />
            )}
            {activeTab === 'nettools' && <NetworkTools />}
            {activeTab === 'webanalysis' && <WebAnalysis />}
            {activeTab === 'smtp' && (
              <SmtpTester
                onNavigateTab={handleSelectNavTab}
                initialTab={smtpInitialTab}
                initialPostureSubView={smtpPostureSubView}
                initialDomain={globalTarget}
              />
            )}
            {activeTab === 'emailtest' && <EmailTester />}
            {activeTab === 'webshell' && <WebshellScanner />}
            {activeTab === 'vulnscan' && <VulnerabilityScanner />}
            {activeTab === 'metasploit' && <MetasploitWorkspace />}
            {activeTab === 'iocdb' && (
              <IocDatabaseView
                initialTarget={globalTarget}
                onPivotTool={(tool, target) => {
                  setGlobalTarget(target);
                  handleSelectNavTab(tool);
                }}
              />
            )}
            {activeTab === 'threatgeomap' && (
              <GlobalThreatOriginMap
                onPivotTool={(tool, target) => {
                  setGlobalTarget(target);
                  handleSelectNavTab(tool);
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

      {/* Global Escalation, SLA Breach & Governance Approval Slide-Over Drawer */}
      <GlobalAlertDrawer
        isOpen={isAlertDrawerOpen}
        feed={globalAlertFeed.feed}
        loading={globalAlertFeed.loading}
        onRefresh={globalAlertFeed.refresh}
        onUpdateFeed={globalAlertFeed.setFeed}
        onClose={() => setIsAlertDrawerOpen(false)}
        onNavigateTab={(tabId, target) => {
          if (target) setGlobalTarget(target);
          handleSelectNavTab(tabId);
        }}
      />

      {/* Global Command Palette (Cmd+K / Ctrl+K) */}
      <GlobalCommandPalette
        isOpen={isCommandPaletteOpen}
        onClose={() => setIsCommandPaletteOpen(false)}
        tabs={filteredTabs}
        dashboardViews={workspaceNav.dashboardViews}
        isDark={isDark}
        onSelectTab={handleSelectNavTab}
        onSelectDashboardView={handleSelectDashboardView}
        onApplyDesignPreset={(preset) => {
          workspaceNav.applyDesignPreset(preset);
          if (preset.recommendedWidgets) {
            handleApplyMinimalWidgets(preset.recommendedWidgets);
          }
        }}
        onToggleTheme={toggleTheme}
        onOpenCustomizer={() => openCustomizer('appearance')}
        onOpenScheduler={() => setIsSchedulerOpen(true)}
        onOpenDossier={(target) => openTargetDossier(target)}
      />

      {/* Unified Hybrid Automated Job Scheduler Slide-Over */}
      <UnifiedSchedulerDrawer
        isOpen={isSchedulerOpen}
        onClose={() => setIsSchedulerOpen(false)}
        onNavigateTab={handleSelectNavTab}
      />

      {/* One-Click Executive Security Posture PDF & HTML Report Modal */}
      <ExecutivePostureReportModal
        open={isExecReportOpen}
        onClose={() => setIsExecReportOpen(false)}
        organizationName={workspaceNav.corporateProfile.organizationName}
      />

      {/* Global Unified 360-Degree Target & Asset Dossier Slide-Over */}
      <TargetDossierDrawer
        isOpen={dossierState.isOpen}
        initialTarget={dossierState.target}
        onClose={() => setDossierState((prev) => ({ ...prev, isOpen: false }))}
        onPivotTool={handleReconPivotTool}
      />
    </div>
  );
}

