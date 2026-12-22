import { useState, useEffect, useCallback } from 'react';

export type NavLayoutMode = 'sidebar' | 'rail' | 'topbar';
export type CanvasWidthMode = 'focused' | 'wide' | 'full';
export type DashboardGridMode = 'expansive' | 'single';
export type WidgetSpanMode = 'full' | 'half';
export type UiDensityMode = 'standard' | 'compact';
export type CorporateEnvironment = 'Production' | 'Staging' | 'Disaster Recovery' | 'Air-Gapped';
export type DataClassification = 'Internal' | 'Confidential' | 'Restricted' | 'Public';

export interface CorporateProfile {
  organizationName: string;
  department: string;
  environment: CorporateEnvironment;
  classification: DataClassification;
  showClassificationBar: boolean;
  utcClock: boolean;
}

export const DEFAULT_CORPORATE_PROFILE: CorporateProfile = {
  organizationName: 'Enterprise Security Operations',
  department: 'Cyber Defense & SIEM',
  environment: 'Production',
  classification: 'Confidential',
  showClassificationBar: true,
  utcClock: true,
};

export interface WorkspacePreset {
  id: string;
  name: string;
  description: string;
  enabledTabIds: string[];
  pinnedTabIds: string[];
  navLayout: NavLayoutMode;
  canvasWidth: CanvasWidthMode;
  dashboardGrid: DashboardGridMode;
}

export const DEFAULT_CATEGORIES = [
  'Overview & SIEM',
  'Hybrid Validation & Deception',
  'Security Monitoring Service',
  'CDR & Sandbox',
  'Vulnerability & Auditing',
  'Intelligence & Recon',
  'Network Diagnostics',
  'Utilities & System',
] as const;

export const DEFAULT_PINNED_TABS = [
  'dashboard',
  'compliance',
  'tenantportal',
  'secmon',
  'syslogsiem',
  'soarhub',
  'soccases',
  'baspurple',
];

export const DEFAULT_WIDGET_SPANS: Record<string, WidgetSpanMode> = {
  siemops: 'full',
  livethreatfeed: 'half',
  netlatency: 'half',
  threatmap: 'full',
  perfmetrics: 'half',
  metadefender: 'half',
  networkmap: 'full',
  reportgen: 'half',
  secmon: 'full',
  threathistory: 'full',
  coretools: 'full',
};

export const WORKSPACE_PRESETS: WorkspacePreset[] = [
  {
    id: 'full_suite',
    name: 'Full Enterprise Suite',
    description: 'All 39 security, hybrid testing, deception, and monitoring modules active with expansive 1480px workspace.',
    enabledTabIds: [
      'dashboard', 'compliance', 'tenantportal', 'cmdb', 'dockerposture', 'baspurple', 'honeypot', 'detectionstudio',
      'metadefender', 'secmon', 'syslogsiem', 'soccases', 'soarhub', 'threathistory', 'networkmap', 'reportgen',
      'iocdb', 'threatgeomap', 'fingerprint', 'dns', 'ping', 'portscan', 'nmap', 'zmap',
      'nettools', 'webanalysis', 'smtp', 'emailtest', 'webshell', 'vulnscan', 'metasploit',
      'threatintel', 'osint', 'pcap', 'ipcalc', 'wpscan', 'cve', 'password', 'settings',
    ],
    pinnedTabIds: ['dashboard', 'compliance', 'tenantportal', 'secmon', 'syslogsiem', 'soarhub', 'soccases', 'baspurple'],
    navLayout: 'sidebar',
    canvasWidth: 'wide',
    dashboardGrid: 'expansive',
  },
  {
    id: 'soc_ops',
    name: 'SOC Operations Center',
    description: 'Focused on real-time SIEM ingestion, SOAR playbooks, detection engineering, deception, case management, and tenant SLAs.',
    enabledTabIds: [
      'dashboard', 'compliance', 'tenantportal', 'cmdb', 'detectionstudio', 'honeypot', 'secmon',
      'syslogsiem', 'soccases', 'soarhub', 'threathistory', 'iocdb', 'threatgeomap', 'reportgen', 'metadefender', 'settings',
    ],
    pinnedTabIds: ['dashboard', 'compliance', 'syslogsiem', 'soarhub', 'soccases', 'detectionstudio'],
    navLayout: 'sidebar',
    canvasWidth: 'full',
    dashboardGrid: 'expansive',
  },
  {
    id: 'threat_hunt',
    name: 'Threat Intelligence & Purple Team',
    description: 'Streamlined for BAS validation, Sigma/YARA engineering, honeypots, IOC enrichment, CVE triage, and PCAP forensics.',
    enabledTabIds: [
      'dashboard', 'compliance', 'baspurple', 'detectionstudio', 'honeypot', 'dockerposture', 'cmdb',
      'osint', 'threatintel', 'iocdb', 'threatgeomap', 'cve', 'pcap', 'webanalysis', 'dns', 'fingerprint', 'metadefender', 'settings',
    ],
    pinnedTabIds: ['dashboard', 'baspurple', 'detectionstudio', 'honeypot', 'iocdb', 'pcap'],
    navLayout: 'rail',
    canvasWidth: 'full',
    dashboardGrid: 'expansive',
  },
  {
    id: 'network_recon',
    name: 'Attack Surface & Compliance Audit',
    description: 'Curated for compliance scoring, Docker CIS/Trivy posture, CMDB inventory, Nmap/ZMap sweeps, and vulnerability auditing.',
    enabledTabIds: [
      'dashboard', 'compliance', 'cmdb', 'dockerposture', 'baspurple', 'secmon', 'nmap', 'zmap', 'portscan', 'networkmap',
      'vulnscan', 'metasploit', 'wpscan', 'webshell', 'ipcalc', 'nettools', 'ping', 'dns', 'settings',
    ],
    pinnedTabIds: ['dashboard', 'compliance', 'cmdb', 'dockerposture', 'nmap', 'vulnscan'],
    navLayout: 'topbar',
    canvasWidth: 'full',
    dashboardGrid: 'expansive',
  },
];

const STORAGE_KEYS = {
  navLayout: 'netsec_nav_layout_v1',
  sidebarWidth: 'netsec_sidebar_width_v1',
  canvasWidth: 'netsec_canvas_width_v1',
  dashboardGrid: 'netsec_dashboard_grid_v1',
  widgetSpans: 'netsec_widget_spans_v1',
  pinnedTabIds: 'netsec_pinned_tabs_v1',
  collapsedCategories: 'netsec_collapsed_categories_v1',
  customCategories: 'netsec_custom_categories_v1',
  categoryOrder: 'netsec_category_order_v1',
  tabCategoryOverrides: 'netsec_tab_category_overrides_v1',
  uiDensity: 'netsec_ui_density_v1',
  corporateProfile: 'netsec_corporate_profile_v1',
} as const;

function readJsonStorage<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function useWorkspaceNavigation() {
  const [navLayout, setNavLayoutState] = useState<NavLayoutMode>(() => {
    const saved = localStorage.getItem(STORAGE_KEYS.navLayout);
    if (saved === 'sidebar' || saved === 'rail' || saved === 'topbar') return saved;
    return 'sidebar';
  });

  const [sidebarWidth, setSidebarWidthState] = useState<number>(() => {
    const raw = Number(localStorage.getItem(STORAGE_KEYS.sidebarWidth));
    if (Number.isFinite(raw) && raw >= 232 && raw <= 340) return raw;
    return 272;
  });

  const [canvasWidth, setCanvasWidthState] = useState<CanvasWidthMode>(() => {
    const saved = localStorage.getItem(STORAGE_KEYS.canvasWidth);
    if (saved === 'focused' || saved === 'wide' || saved === 'full') return saved;
    return 'wide';
  });

  const [dashboardGrid, setDashboardGridState] = useState<DashboardGridMode>(() => {
    const saved = localStorage.getItem(STORAGE_KEYS.dashboardGrid);
    if (saved === 'expansive' || saved === 'single') return saved;
    return 'expansive';
  });

  const [widgetSpans, setWidgetSpansState] = useState<Record<string, WidgetSpanMode>>(() => ({
    ...DEFAULT_WIDGET_SPANS,
    ...readJsonStorage<Record<string, WidgetSpanMode>>(STORAGE_KEYS.widgetSpans, {}),
  }));

  const [pinnedTabIds, setPinnedTabIdsState] = useState<string[]>(() => {
    const parsed = readJsonStorage<unknown>(STORAGE_KEYS.pinnedTabIds, DEFAULT_PINNED_TABS);
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === 'string') : DEFAULT_PINNED_TABS;
  });

  const [collapsedCategories, setCollapsedCategoriesState] = useState<string[]>(() => {
    const parsed = readJsonStorage<unknown>(STORAGE_KEYS.collapsedCategories, []);
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === 'string') : [];
  });

  const [customCategories, setCustomCategoriesState] = useState<string[]>(() => {
    const parsed = readJsonStorage<unknown>(STORAGE_KEYS.customCategories, []);
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === 'string' && v.trim().length > 0) : [];
  });

  const [categoryOrder, setCategoryOrderState] = useState<string[]>(() => {
    const parsed = readJsonStorage<unknown>(STORAGE_KEYS.categoryOrder, [...DEFAULT_CATEGORIES]);
    if (!Array.isArray(parsed) || parsed.length === 0) return [...DEFAULT_CATEGORIES];
    const clean = parsed.filter((v): v is string => typeof v === 'string' && v.trim().length > 0);
    const missingDefaults = DEFAULT_CATEGORIES.filter((c) => !clean.includes(c));
    return [...clean, ...missingDefaults];
  });

  const [tabCategoryOverrides, setTabCategoryOverridesState] = useState<Record<string, string>>(() => {
    const parsed = readJsonStorage<unknown>(STORAGE_KEYS.tabCategoryOverrides, {});
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, string>;
    }
    return {};
  });

  const [uiDensity, setUiDensityState] = useState<UiDensityMode>(() => {
    const saved = localStorage.getItem(STORAGE_KEYS.uiDensity);
    if (saved === 'standard' || saved === 'compact') return saved;
    return 'standard';
  });

  const [corporateProfile, setCorporateProfileState] = useState<CorporateProfile>(() => {
    const parsed = readJsonStorage<Partial<CorporateProfile>>(STORAGE_KEYS.corporateProfile, {});
    return {
      ...DEFAULT_CORPORATE_PROFILE,
      ...(parsed && typeof parsed === 'object' ? parsed : {}),
    };
  });

  // Sync to localStorage
  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEYS.navLayout, navLayout); } catch {}
  }, [navLayout]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEYS.sidebarWidth, String(sidebarWidth)); } catch {}
  }, [sidebarWidth]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEYS.canvasWidth, canvasWidth); } catch {}
  }, [canvasWidth]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEYS.dashboardGrid, dashboardGrid); } catch {}
  }, [dashboardGrid]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEYS.widgetSpans, JSON.stringify(widgetSpans)); } catch {}
  }, [widgetSpans]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEYS.pinnedTabIds, JSON.stringify(pinnedTabIds)); } catch {}
  }, [pinnedTabIds]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEYS.collapsedCategories, JSON.stringify(collapsedCategories)); } catch {}
  }, [collapsedCategories]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEYS.customCategories, JSON.stringify(customCategories)); } catch {}
  }, [customCategories]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEYS.categoryOrder, JSON.stringify(categoryOrder)); } catch {}
  }, [categoryOrder]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEYS.tabCategoryOverrides, JSON.stringify(tabCategoryOverrides)); } catch {}
  }, [tabCategoryOverrides]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEYS.uiDensity, uiDensity); } catch {}
  }, [uiDensity]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEYS.corporateProfile, JSON.stringify(corporateProfile)); } catch {}
  }, [corporateProfile]);

  const setNavLayout = useCallback((mode: NavLayoutMode) => setNavLayoutState(mode), []);

  const setSidebarWidth = useCallback((width: number) => {
    const clamped = Math.max(232, Math.min(340, Math.round(width)));
    setSidebarWidthState(clamped);
  }, []);

  const setCanvasWidth = useCallback((mode: CanvasWidthMode) => setCanvasWidthState(mode), []);
  const setDashboardGrid = useCallback((mode: DashboardGridMode) => setDashboardGridState(mode), []);
  const setUiDensity = useCallback((mode: UiDensityMode) => setUiDensityState(mode), []);

  const updateCorporateProfile = useCallback((patch: Partial<CorporateProfile>) => {
    setCorporateProfileState((prev) => ({
      ...prev,
      ...patch,
      organizationName:
        patch.organizationName !== undefined
          ? patch.organizationName.slice(0, 64)
          : prev.organizationName,
      department:
        patch.department !== undefined ? patch.department.slice(0, 48) : prev.department,
    }));
  }, []);

  const toggleWidgetSpan = useCallback((widgetId: string) => {
    setWidgetSpansState((prev) => ({
      ...prev,
      [widgetId]: (prev[widgetId] ?? 'full') === 'full' ? 'half' : 'full',
    }));
  }, []);

  const togglePinTab = useCallback((tabId: string) => {
    setPinnedTabIdsState((prev) =>
      prev.includes(tabId) ? prev.filter((id) => id !== tabId) : [...prev, tabId]
    );
  }, []);

  const setPinnedTabIds = useCallback((ids: string[]) => {
    setPinnedTabIdsState(ids);
  }, []);

  const toggleCategoryCollapse = useCallback((category: string) => {
    setCollapsedCategoriesState((prev) =>
      prev.includes(category) ? prev.filter((c) => c !== category) : [...prev, category]
    );
  }, []);

  const expandAllCategories = useCallback(() => {
    setCollapsedCategoriesState([]);
  }, []);

  const collapseAllCategories = useCallback((allCategories: string[]) => {
    setCollapsedCategoriesState(allCategories);
  }, []);

  const addCustomCategory = useCallback((rawName: string): { ok: boolean; error?: string } => {
    const name = rawName.trim().slice(0, 40);
    if (!name) return { ok: false, error: 'Group name cannot be empty.' };
    const existing = new Set([
      ...DEFAULT_CATEGORIES.map((c) => c.toLowerCase()),
      ...customCategories.map((c) => c.toLowerCase()),
    ]);
    if (existing.has(name.toLowerCase())) {
      return { ok: false, error: 'A menu group with that name already exists.' };
    }
    setCustomCategoriesState((prev) => [name, ...prev]);
    setCategoryOrderState((prev) => [name, ...prev.filter((c) => c !== name)]);
    return { ok: true };
  }, [customCategories]);

  const deleteCustomCategory = useCallback((name: string) => {
    if ((DEFAULT_CATEGORIES as readonly string[]).includes(name)) return;
    setCustomCategoriesState((prev) => prev.filter((c) => c !== name));
    setCategoryOrderState((prev) => prev.filter((c) => c !== name));
    setCollapsedCategoriesState((prev) => prev.filter((c) => c !== name));
    setTabCategoryOverridesState((prev) => {
      const next = { ...prev };
      for (const [tabId, cat] of Object.entries(next)) {
        if (cat === name) delete next[tabId];
      }
      return next;
    });
  }, []);

  const moveCategoryOrder = useCallback((category: string, direction: -1 | 1) => {
    setCategoryOrderState((prev) => {
      const idx = prev.indexOf(category);
      const targetIdx = idx + direction;
      if (idx === -1 || targetIdx < 0 || targetIdx >= prev.length) return prev;
      const next = [...prev];
      [next[idx], next[targetIdx]] = [next[targetIdx], next[idx]];
      return next;
    });
  }, []);

  const reorderCategories = useCallback((draggedCategory: string, targetCategory: string) => {
    if (draggedCategory === targetCategory) return;
    setCategoryOrderState((prev) => {
      const fromIdx = prev.indexOf(draggedCategory);
      const toIdx = prev.indexOf(targetCategory);
      if (fromIdx === -1 || toIdx === -1) return prev;
      const next = [...prev];
      const [moved] = next.splice(fromIdx, 1);
      next.splice(toIdx, 0, moved);
      return next;
    });
  }, []);

  const assignTabCategory = useCallback((tabId: string, category: string, defaultCategory: string) => {
    setTabCategoryOverridesState((prev) => {
      const next = { ...prev };
      if (category === defaultCategory) {
        delete next[tabId];
      } else {
        next[tabId] = category;
      }
      return next;
    });
  }, []);

  const resetMenuStructure = useCallback(() => {
    setNavLayoutState('sidebar');
    setSidebarWidthState(272);
    setCanvasWidthState('wide');
    setDashboardGridState('expansive');
    setWidgetSpansState({ ...DEFAULT_WIDGET_SPANS });
    setPinnedTabIdsState([...DEFAULT_PINNED_TABS]);
    setCollapsedCategoriesState([]);
    setCustomCategoriesState([]);
    setCategoryOrderState([...DEFAULT_CATEGORIES]);
    setTabCategoryOverridesState({});
    setUiDensityState('standard');
  }, []);

  // Build deduplicated ordered list of all active categories (built-in + custom)
  const orderedCategories = (() => {
    const allKnown = [...DEFAULT_CATEGORIES, ...customCategories];
    const validSet = new Set(allKnown);
    const ordered = categoryOrder.filter((c) => validSet.has(c));
    const missing = allKnown.filter((c) => !ordered.includes(c));
    return [...ordered, ...missing];
  })();

  return {
    navLayout,
    setNavLayout,
    sidebarWidth,
    setSidebarWidth,
    canvasWidth,
    setCanvasWidth,
    dashboardGrid,
    setDashboardGrid,
    uiDensity,
    setUiDensity,
    corporateProfile,
    updateCorporateProfile,
    widgetSpans,
    toggleWidgetSpan,
    pinnedTabIds,
    togglePinTab,
    setPinnedTabIds,
    collapsedCategories,
    toggleCategoryCollapse,
    expandAllCategories,
    collapseAllCategories,
    customCategories,
    addCustomCategory,
    deleteCustomCategory,
    orderedCategories,
    moveCategoryOrder,
    reorderCategories,
    tabCategoryOverrides,
    assignTabCategory,
    resetMenuStructure,
  };
}
