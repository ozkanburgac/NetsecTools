import { useState, useEffect, useCallback } from 'react';

export type NavLayoutMode = 'sidebar' | 'rail' | 'topbar';
export type CanvasWidthMode = 'focused' | 'wide' | 'full';
export type DashboardGridMode = 'expansive' | 'single';
export type WidgetSpanMode = 'full' | 'half';
export type UiDensityMode = 'airy' | 'standard' | 'compact';
export type CorporateEnvironment = 'Production' | 'Staging' | 'Disaster Recovery' | 'Air-Gapped';
export type DataClassification = 'Internal' | 'Confidential' | 'Restricted' | 'Public';

export type AccentColorMode = 'blue' | 'slate' | 'emerald' | 'indigo' | 'amber';
export type SurfaceStyleMode = 'hairline' | 'soft' | 'elevated';
export type CornerRadiusMode = 'sharp' | 'balanced' | 'soft';
export type FontScaleMode = 'sm' | 'md' | 'lg';

export interface DesignSystemConfig {
  accentColor: AccentColorMode;
  surfaceStyle: SurfaceStyleMode;
  cornerRadius: CornerRadiusMode;
  fontScale: FontScaleMode;
  minimalMode: boolean;
  sidebarAccordion: boolean;
  showSlaBanner: boolean;
  showQuickLaunch: boolean;
  showWidgetHeaders: boolean;
}

export const DEFAULT_DESIGN_CONFIG: DesignSystemConfig = {
  accentColor: 'blue',
  surfaceStyle: 'hairline',
  cornerRadius: 'balanced',
  fontScale: 'md',
  minimalMode: true,
  sidebarAccordion: true,
  showSlaBanner: false,
  showQuickLaunch: false,
  showWidgetHeaders: false,
};

export interface DesignPreset {
  id: string;
  name: string;
  description: string;
  theme?: 'light' | 'dark';
  navLayout: NavLayoutMode;
  canvasWidth: CanvasWidthMode;
  dashboardGrid: DashboardGridMode;
  uiDensity: UiDensityMode;
  design: Partial<DesignSystemConfig>;
  showClassificationBar: boolean;
  recommendedWidgets?: string[];
}

export const MINIMAL_WIDGET_IDS = [
  'siemops',
  'posturedrift',
  'livethreatfeed',
  'netlatency',
  'threatmap',
];

export interface DashboardViewTab {
  id: string;
  name: string;
  widgetIds: string[];
  builtIn?: boolean;
}

export const DEFAULT_DASHBOARD_VIEWS: DashboardViewTab[] = [
  {
    id: 'overview',
    name: 'Overview',
    widgetIds: MINIMAL_WIDGET_IDS,
    builtIn: true,
  },
  {
    id: 'soc_live',
    name: 'SOC Live',
    widgetIds: ['siemops', 'secmon', 'threathistory'],
    builtIn: true,
  },
  {
    id: 'purple_team',
    name: 'Purple Team',
    widgetIds: ['siemops', 'threatmap', 'reportgen'],
    builtIn: true,
  },
];

export const DESIGN_PRESETS: DesignPreset[] = [
  {
    id: 'minimal_focus',
    name: 'Minimalist Focus',
    description: 'Calm hairline surfaces, accordion menu, hidden edit chrome, and 4 essential live widgets.',
    navLayout: 'sidebar',
    canvasWidth: 'wide',
    dashboardGrid: 'expansive',
    uiDensity: 'airy',
    showClassificationBar: false,
    design: {
      accentColor: 'blue',
      surfaceStyle: 'hairline',
      cornerRadius: 'balanced',
      fontScale: 'md',
      minimalMode: true,
      sidebarAccordion: true,
      showSlaBanner: false,
      showQuickLaunch: false,
      showWidgetHeaders: false,
    },
    recommendedWidgets: MINIMAL_WIDGET_IDS,
  },
  {
    id: 'executive_calm',
    name: 'Executive Calm',
    description: 'Generous whitespace, soft elevated cards, focused reading width, and uncluttered monochrome slate accents.',
    navLayout: 'rail',
    canvasWidth: 'focused',
    dashboardGrid: 'single',
    uiDensity: 'airy',
    showClassificationBar: false,
    design: {
      accentColor: 'slate',
      surfaceStyle: 'elevated',
      cornerRadius: 'soft',
      fontScale: 'lg',
      minimalMode: true,
      sidebarAccordion: true,
      showSlaBanner: false,
      showQuickLaunch: false,
      showWidgetHeaders: false,
    },
    recommendedWidgets: ['siemops', 'threatmap', 'reportgen'],
  },
  {
    id: 'soc_command',
    name: 'SOC High-Density',
    description: 'Compact edge-to-edge telemetry, live SLA timers, governance bar, and multi-column wall layout.',
    navLayout: 'sidebar',
    canvasWidth: 'full',
    dashboardGrid: 'expansive',
    uiDensity: 'compact',
    showClassificationBar: true,
    design: {
      accentColor: 'emerald',
      surfaceStyle: 'hairline',
      cornerRadius: 'sharp',
      fontScale: 'sm',
      minimalMode: false,
      sidebarAccordion: false,
      showSlaBanner: true,
      showQuickLaunch: true,
      showWidgetHeaders: true,
    },
    recommendedWidgets: ['siemops', 'livethreatfeed', 'netlatency', 'threatmap', 'secmon', 'threathistory'],
  },
  {
    id: 'editorial_top',
    name: 'Top-Bar Clean',
    description: 'Zero left sidebar for full horizontal breathing room with soft tinted cards and crisp indigo focus.',
    navLayout: 'topbar',
    canvasWidth: 'wide',
    dashboardGrid: 'expansive',
    uiDensity: 'standard',
    showClassificationBar: false,
    design: {
      accentColor: 'indigo',
      surfaceStyle: 'soft',
      cornerRadius: 'balanced',
      fontScale: 'md',
      minimalMode: true,
      sidebarAccordion: true,
      showSlaBanner: false,
      showQuickLaunch: false,
      showWidgetHeaders: false,
    },
  },
];

export interface SavedCustomDesign {
  id: string;
  name: string;
  savedAt: string;
  navLayout: NavLayoutMode;
  canvasWidth: CanvasWidthMode;
  dashboardGrid: DashboardGridMode;
  uiDensity: UiDensityMode;
  showClassificationBar: boolean;
  design: DesignSystemConfig;
}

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
  showClassificationBar: false,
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
  'Command & SOC',
  'Email & Perimeter',
  'Security Monitoring Service',
  'Threat Intel & Assets',
] as const;

export const DEFAULT_PINNED_TABS = [
  'dashboard',
  'smtp',
  'secmon',
  'syslogsiem',
  'soccases',
];

const INITIAL_COLLAPSED_CATEGORIES: string[] = [
  'Security Monitoring Service',
  'Threat Intel & Assets',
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
    name: 'Full Security Suite',
    description: 'All security monitoring, mail gateway testing, SIEM, purple-team, and recon modules active.',
    enabledTabIds: [
      'dashboard', 'compliance', 'bas', 'detectionstudio', 'cmdb', 'dockerposture', 'deception', 'tenantportal',
      'metadefender', 'secmon', 'syslogsiem', 'soccases', 'soarhub', 'threathistory', 'networkmap', 'reportgen',
      'iocdb', 'threatgeomap', 'fingerprint', 'dns', 'nmap', 'zmap',
      'nettools', 'webanalysis', 'smtp', 'emailtest', 'webshell', 'vulnscan', 'metasploit',
      'threatintel', 'osint', 'pcap', 'ipcalc', 'wpscan', 'cve', 'password', 'settings',
    ],
    pinnedTabIds: ['dashboard', 'secmon', 'smtp', 'nmap', 'syslogsiem'],
    navLayout: 'sidebar',
    canvasWidth: 'wide',
    dashboardGrid: 'expansive',
  },
  {
    id: 'soc_ops',
    name: 'SOC Operations Center',
    description: 'Focused on live security monitoring, SIEM ingestion, SOAR playbooks, detection engineering, and cases.',
    enabledTabIds: [
      'dashboard', 'compliance', 'detectionstudio', 'deception', 'tenantportal', 'cmdb', 'secmon', 'nmap', 'zmap', 'syslogsiem', 'soccases', 'soarhub', 'threathistory',
      'iocdb', 'threatgeomap', 'reportgen', 'metadefender', 'settings',
    ],
    pinnedTabIds: ['dashboard', 'secmon', 'syslogsiem', 'detectionstudio', 'soccases'],
    navLayout: 'sidebar',
    canvasWidth: 'full',
    dashboardGrid: 'expansive',
  },
  {
    id: 'mail_web_sec',
    name: 'Mail Gateway & Web Security',
    description: 'Streamlined for SMTP gateway attack simulation, SPF/DKIM/DMARC audits, web analysis, and vuln scanning.',
    enabledTabIds: [
      'dashboard', 'smtp', 'emailtest', 'webanalysis', 'vulnscan', 'webshell', 'wpscan', 'dns', 'secmon', 'nmap', 'cve', 'reportgen', 'settings',
    ],
    pinnedTabIds: ['dashboard', 'smtp', 'emailtest', 'webanalysis', 'secmon'],
    navLayout: 'sidebar',
    canvasWidth: 'wide',
    dashboardGrid: 'expansive',
  },
  {
    id: 'network_recon',
    name: 'Attack Surface & Pentest Ops',
    description: 'Curated for Security Monitoring, Nmap/ZMap sweeps, CMDB inventory, BAS drills, and pentest reporting.',
    enabledTabIds: [
      'dashboard', 'compliance', 'cmdb', 'dockerposture', 'bas', 'tenantportal', 'reportgen', 'secmon', 'nmap', 'zmap', 'networkmap',
      'vulnscan', 'metasploit', 'wpscan', 'webshell', 'ipcalc', 'nettools', 'dns', 'settings',
    ],
    pinnedTabIds: ['dashboard', 'secmon', 'nmap', 'zmap', 'bas'],
    navLayout: 'topbar',
    canvasWidth: 'wide',
    dashboardGrid: 'expansive',
  },
];

const STORAGE_KEYS = {
  navLayout: 'netsec_nav_layout_v1',
  sidebarWidth: 'netsec_sidebar_width_v1',
  canvasWidth: 'netsec_canvas_width_v1',
  dashboardGrid: 'netsec_dashboard_grid_v1',
  widgetSpans: 'netsec_widget_spans_v1',
  pinnedTabIds: 'netsec_pinned_tabs_v2',
  collapsedCategories: 'netsec_collapsed_categories_v3',
  customCategories: 'netsec_custom_categories_v2',
  categoryOrder: 'netsec_category_order_v2',
  tabCategoryOverrides: 'netsec_tab_category_overrides_v2',
  uiDensity: 'netsec_ui_density_v2',
  corporateProfile: 'netsec_corporate_profile_v2',
  designConfig: 'netsec_design_config_v1',
  savedCustomDesigns: 'netsec_saved_custom_designs_v1',
  dashboardViews: 'netsec_dashboard_views_v1',
  activeDashboardViewId: 'netsec_active_dashboard_view_v1',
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
    if (Number.isFinite(raw) && raw >= 224 && raw <= 340) return raw;
    return 252;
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
    try {
      if (!localStorage.getItem('netsec_migrated_4domains_v1')) {
        localStorage.setItem('netsec_migrated_4domains_v1', '1');
        localStorage.setItem(STORAGE_KEYS.categoryOrder, JSON.stringify([...DEFAULT_CATEGORIES]));
        localStorage.setItem(STORAGE_KEYS.collapsedCategories, JSON.stringify(INITIAL_COLLAPSED_CATEGORIES));
        return [...INITIAL_COLLAPSED_CATEGORIES];
      }
    } catch {}
    const parsed = readJsonStorage<unknown>(STORAGE_KEYS.collapsedCategories, INITIAL_COLLAPSED_CATEGORIES);
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === 'string') : INITIAL_COLLAPSED_CATEGORIES;
  });

  const [customCategories, setCustomCategoriesState] = useState<string[]>(() => {
    const parsed = readJsonStorage<unknown>(STORAGE_KEYS.customCategories, []);
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === 'string' && v.trim().length > 0) : [];
  });

  const [categoryOrder, setCategoryOrderState] = useState<string[]>(() => {
    const legacySet = new Set(['Overview', 'Email & Web Security', 'SIEM & Incident Ops', 'Purple Team & Assets', 'Threat Intel & Tools']);
    const parsed = readJsonStorage<unknown>(STORAGE_KEYS.categoryOrder, [...DEFAULT_CATEGORIES]);
    if (!Array.isArray(parsed) || parsed.length === 0) return [...DEFAULT_CATEGORIES];
    const clean = parsed.filter((v): v is string => typeof v === 'string' && v.trim().length > 0 && !legacySet.has(v));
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
    if (saved === 'airy' || saved === 'standard' || saved === 'compact') return saved;
    return 'airy';
  });

  const [corporateProfile, setCorporateProfileState] = useState<CorporateProfile>(() => {
    const parsed = readJsonStorage<Partial<CorporateProfile>>(STORAGE_KEYS.corporateProfile, {});
    return {
      ...DEFAULT_CORPORATE_PROFILE,
      ...(parsed && typeof parsed === 'object' ? parsed : {}),
    };
  });

  const [designConfig, setDesignConfigState] = useState<DesignSystemConfig>(() => {
    const parsed = readJsonStorage<Partial<DesignSystemConfig>>(STORAGE_KEYS.designConfig, {});
    return {
      ...DEFAULT_DESIGN_CONFIG,
      ...(parsed && typeof parsed === 'object' ? parsed : {}),
    };
  });

  const [savedCustomDesigns, setSavedCustomDesignsState] = useState<SavedCustomDesign[]>(() => {
    const parsed = readJsonStorage<unknown>(STORAGE_KEYS.savedCustomDesigns, []);
    return Array.isArray(parsed) ? (parsed as SavedCustomDesign[]) : [];
  });

  const [dashboardViews, setDashboardViewsState] = useState<DashboardViewTab[]>(() => {
    const parsed = readJsonStorage<unknown>(STORAGE_KEYS.dashboardViews, DEFAULT_DASHBOARD_VIEWS);
    if (!Array.isArray(parsed) || parsed.length === 0) return DEFAULT_DASHBOARD_VIEWS;
    return parsed as DashboardViewTab[];
  });

  const [activeDashboardViewId, setActiveDashboardViewIdState] = useState<string>(() => {
    const saved = localStorage.getItem(STORAGE_KEYS.activeDashboardViewId);
    return saved || 'overview';
  });

  // Apply live CSS tokens to <html> immediately whenever designConfig changes
  useEffect(() => {
    const root = document.documentElement;
    root.dataset.accent = designConfig.accentColor;
    root.dataset.surface = designConfig.surfaceStyle;
    root.dataset.radius = designConfig.cornerRadius;
    root.dataset.fontScale = designConfig.fontScale;
    root.dataset.minimal = designConfig.minimalMode ? 'true' : 'false';
  }, [designConfig]);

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

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEYS.designConfig, JSON.stringify(designConfig)); } catch {}
  }, [designConfig]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEYS.savedCustomDesigns, JSON.stringify(savedCustomDesigns)); } catch {}
  }, [savedCustomDesigns]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEYS.dashboardViews, JSON.stringify(dashboardViews)); } catch {}
  }, [dashboardViews]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEYS.activeDashboardViewId, activeDashboardViewId); } catch {}
  }, [activeDashboardViewId]);

  const setNavLayout = useCallback((mode: NavLayoutMode) => setNavLayoutState(mode), []);

  const setSidebarWidth = useCallback((width: number) => {
    const clamped = Math.max(224, Math.min(340, Math.round(width)));
    setSidebarWidthState(clamped);
  }, []);

  const setCanvasWidth = useCallback((mode: CanvasWidthMode) => setCanvasWidthState(mode), []);
  const setDashboardGrid = useCallback((mode: DashboardGridMode) => setDashboardGridState(mode), []);
  const setUiDensity = useCallback((mode: UiDensityMode) => setUiDensityState(mode), []);

  const updateDesignConfig = useCallback((patch: Partial<DesignSystemConfig>) => {
    setDesignConfigState((prev) => ({ ...prev, ...patch }));
  }, []);

  const applyDesignPreset = useCallback((preset: DesignPreset) => {
    setNavLayoutState(preset.navLayout);
    setCanvasWidthState(preset.canvasWidth);
    setDashboardGridState(preset.dashboardGrid);
    setUiDensityState(preset.uiDensity);
    setCorporateProfileState((prev) => ({
      ...prev,
      showClassificationBar: preset.showClassificationBar,
    }));
    setDesignConfigState((prev) => ({
      ...prev,
      ...preset.design,
    }));
  }, []);

  const saveCustomDesign = useCallback((rawName: string): { ok: boolean; error?: string } => {
    const name = rawName.trim().slice(0, 36);
    if (!name) return { ok: false, error: 'Enter a name for your design.' };
    const entry: SavedCustomDesign = {
      id: `design_${Date.now()}`,
      name,
      savedAt: new Date().toISOString(),
      navLayout,
      canvasWidth,
      dashboardGrid,
      uiDensity,
      showClassificationBar: corporateProfile.showClassificationBar,
      design: { ...designConfig },
    };
    setSavedCustomDesignsState((prev) => [entry, ...prev].slice(0, 8));
    return { ok: true };
  }, [navLayout, canvasWidth, dashboardGrid, uiDensity, corporateProfile.showClassificationBar, designConfig]);

  const applySavedCustomDesign = useCallback((saved: SavedCustomDesign) => {
    setNavLayoutState(saved.navLayout);
    setCanvasWidthState(saved.canvasWidth);
    setDashboardGridState(saved.dashboardGrid);
    setUiDensityState(saved.uiDensity);
    setCorporateProfileState((prev) => ({
      ...prev,
      showClassificationBar: saved.showClassificationBar,
    }));
    setDesignConfigState({ ...DEFAULT_DESIGN_CONFIG, ...saved.design });
  }, []);

  const deleteCustomDesign = useCallback((id: string) => {
    setSavedCustomDesignsState((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const setActiveDashboardViewId = useCallback((id: string) => {
    setActiveDashboardViewIdState(id);
  }, []);

  const createDashboardView = useCallback((rawName: string, widgetIds: string[]): DashboardViewTab | null => {
    const name = rawName.trim().slice(0, 32);
    if (!name) return null;
    const view: DashboardViewTab = {
      id: `view_${Date.now()}`,
      name,
      widgetIds: widgetIds.length > 0 ? [...widgetIds] : [...MINIMAL_WIDGET_IDS],
    };
    setDashboardViewsState((prev) => [...prev, view].slice(0, 10));
    setActiveDashboardViewIdState(view.id);
    return view;
  }, []);

  const renameDashboardView = useCallback((id: string, rawName: string) => {
    const name = rawName.trim().slice(0, 32);
    if (!name) return;
    setDashboardViewsState((prev) =>
      prev.map((v) => (v.id === id ? { ...v, name } : v))
    );
  }, []);

  const deleteDashboardView = useCallback((id: string) => {
    setDashboardViewsState((prev) => {
      const target = prev.find((v) => v.id === id);
      if (!target || target.builtIn || prev.length <= 1) return prev;
      const next = prev.filter((v) => v.id !== id);
      setActiveDashboardViewIdState((curr) => (curr === id ? next[0]?.id || 'overview' : curr));
      return next;
    });
  }, []);

  const updateDashboardViewWidgets = useCallback((id: string, widgetIds: string[]) => {
    setDashboardViewsState((prev) =>
      prev.map((v) => (v.id === id ? { ...v, widgetIds: [...widgetIds] } : v))
    );
  }, []);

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

  // Build deduplicated ordered list of all active categories (built-in + custom)
  const orderedCategories = (() => {
    const allKnown = [...DEFAULT_CATEGORIES, ...customCategories];
    const validSet = new Set(allKnown);
    const ordered = categoryOrder.filter((c) => validSet.has(c));
    const missing = allKnown.filter((c) => !ordered.includes(c));
    return [...ordered, ...missing];
  })();

  const toggleCategoryCollapse = useCallback(
    (category: string) => {
      setCollapsedCategoriesState((prev) => {
        const isCurrentlyCollapsed = prev.includes(category);
        if (designConfig.sidebarAccordion && isCurrentlyCollapsed) {
          // Accordion mode: expand this category and quietly collapse all others
          return orderedCategories.filter((c) => c !== category);
        }
        return isCurrentlyCollapsed
          ? prev.filter((c) => c !== category)
          : [...prev, category];
      });
    },
    [designConfig.sidebarAccordion, orderedCategories]
  );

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
    setSidebarWidthState(252);
    setCanvasWidthState('wide');
    setDashboardGridState('expansive');
    setWidgetSpansState({ ...DEFAULT_WIDGET_SPANS });
    setPinnedTabIdsState([...DEFAULT_PINNED_TABS]);
    setCollapsedCategoriesState([...INITIAL_COLLAPSED_CATEGORIES]);
    setCustomCategoriesState([]);
    setCategoryOrderState([...DEFAULT_CATEGORIES]);
    setTabCategoryOverridesState({});
    setUiDensityState('airy');
    setDesignConfigState({ ...DEFAULT_DESIGN_CONFIG });
    setCorporateProfileState((prev) => ({ ...prev, showClassificationBar: false }));
  }, []);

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
    designConfig,
    updateDesignConfig,
    applyDesignPreset,
    savedCustomDesigns,
    saveCustomDesign,
    applySavedCustomDesign,
    deleteCustomDesign,
    dashboardViews,
    activeDashboardViewId,
    setActiveDashboardViewId,
    createDashboardView,
    renameDashboardView,
    deleteDashboardView,
    updateDashboardViewWidgets,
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
