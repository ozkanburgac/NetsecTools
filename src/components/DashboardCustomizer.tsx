import React, { useState, useMemo, useEffect } from 'react';
import {
  Palette,
  Check,
  LayoutDashboard,
  Sliders,
  X,
  EyeOff,
  Search,
  GripVertical,
  ArrowUp,
  ArrowDown,
  PanelLeft,
  Columns2,
  PanelTop,
  Maximize2,
  Minimize2,
  Star,
  FolderPlus,
  Trash2,
  RotateCcw,
  Sun,
  Moon,
  Layers,
  Building2,
  BookmarkPlus,
} from 'lucide-react';
import { reorderIdList } from './DashboardWidgetFrame';
import type { CustomizerSection } from './WorkspaceNavigation';
import {
  WORKSPACE_PRESETS,
  DESIGN_PRESETS,
  MINIMAL_WIDGET_IDS,
  type NavLayoutMode,
  type CanvasWidthMode,
  type DashboardGridMode,
  type WidgetSpanMode,
  type WorkspacePreset,
  type UiDensityMode,
  type CorporateProfile,
  type CorporateEnvironment,
  type DataClassification,
  type DesignSystemConfig,
  type DesignPreset,
  type SavedCustomDesign,
  type AccentColorMode,
  type SurfaceStyleMode,
  type CornerRadiusMode,
  type FontScaleMode,
} from '../hooks/useWorkspaceNavigation';

export interface SidebarTabItem {
  id: string;
  name: string;
  category?: string;
  defaultCategory?: string;
  icon: any;
}

export interface DashboardWidgetOption {
  id: string;
  name: string;
  description: string;
  category: string;
}

export const ALL_DASHBOARD_WIDGETS: DashboardWidgetOption[] = [
  { id: 'siemops', name: 'SIEM Operations & Response', description: 'Live Syslog Collector status, open alerts, correlated attacks, and IOC hits.', category: 'SIEM Analytics' },
  { id: 'posturedrift', name: 'Email Posture & Drift Watchlist', description: 'Continuous SPF, DKIM, DMARC, and MTA-STS domain monitoring with live drift alerts.', category: 'Email Security' },
  { id: 'livethreatfeed', name: 'Live Threat Feed', description: 'Latest global security advisories and active threat intelligence.', category: 'Threat Intelligence' },
  { id: 'netlatency', name: 'Network Latency', description: 'Real-time ping response times (ms) to configured monitoring targets.', category: 'Telemetry' },
  { id: 'threatmap', name: 'Global Threat Heatmap', description: 'Interactive world threat origin map with category filters.', category: 'Visualization' },
  { id: 'perfmetrics', name: 'System & Network Performance', description: 'Live latency and memory telemetry charts.', category: 'Telemetry' },
  { id: 'metadefender', name: 'CDR & Multi-AV Sandbox', description: 'File, URL, and hash sanitization and malware scanning.', category: 'Sandbox' },
  { id: 'networkmap', name: 'Network Topology Map', description: 'Interactive graph of network nodes, subnets, and connections.', category: 'Visualization' },
  { id: 'reportgen', name: 'Security Report Generator', description: 'Pentest finding tracker, CVSS v3.1 calculator, and PDF export.', category: 'Reporting' },
  { id: 'secmon', name: 'Security Monitoring Service', description: 'Continuous port auditor and live anomaly alerts.', category: 'Monitoring' },
  { id: 'threathistory', name: 'SIEM Threat History', description: 'Filterable historical threat log table.', category: 'SIEM Analytics' },
  { id: 'coretools', name: 'Quick Access Core Tools', description: 'Shortcut cards for OSINT, IP Calc, Nmap, ZMap, and PCAP tools.', category: 'Shortcuts' },
];

export interface DashboardCustomizerProps {
  allTabs: SidebarTabItem[];
  enabledTabIds: string[];
  onToggleTab: (tabId: string) => void;
  onResetTabs: () => void;
  onSelectAllTabs: () => void;

  enabledWidgetIds: string[];
  widgetOrder: string[];
  widgetSpans: Record<string, WidgetSpanMode>;
  onToggleWidget: (widgetId: string) => void;
  onToggleWidgetSpan: (widgetId: string) => void;
  onReorderWidgets: (newOrder: string[]) => void;
  onResetWidgets: () => void;
  onSelectAllWidgets: () => void;
  onApplyMinimalWidgets?: (ids?: string[]) => void;

  navLayout: NavLayoutMode;
  onChangeNavLayout: (mode: NavLayoutMode) => void;
  canvasWidth: CanvasWidthMode;
  onChangeCanvasWidth: (mode: CanvasWidthMode) => void;
  dashboardGrid: DashboardGridMode;
  onChangeDashboardGrid: (mode: DashboardGridMode) => void;
  uiDensity: UiDensityMode;
  onChangeUiDensity: (mode: UiDensityMode) => void;
  corporateProfile: CorporateProfile;
  onUpdateCorporateProfile: (patch: Partial<CorporateProfile>) => void;
  isDark: boolean;
  onToggleTheme: () => void;

  designConfig: DesignSystemConfig;
  onUpdateDesignConfig: (patch: Partial<DesignSystemConfig>) => void;
  onApplyDesignPreset: (preset: DesignPreset) => void;
  savedCustomDesigns: SavedCustomDesign[];
  onSaveCustomDesign: (name: string) => { ok: boolean; error?: string };
  onApplySavedCustomDesign: (saved: SavedCustomDesign) => void;
  onDeleteCustomDesign: (id: string) => void;

  pinnedTabIds: string[];
  onTogglePinTab: (tabId: string) => void;
  orderedCategories: string[];
  customCategories: string[];
  onAddCustomCategory: (name: string) => { ok: boolean; error?: string };
  onDeleteCustomCategory: (name: string) => void;
  onMoveCategoryOrder: (category: string, direction: -1 | 1) => void;
  onAssignTabCategory: (tabId: string, category: string, defaultCategory: string) => void;
  onApplyPreset: (preset: WorkspacePreset) => void;
  onResetMenuStructure: () => void;

  initialSection?: CustomizerSection;
  isOpen: boolean;
  onClose: () => void;
}

const ACCENT_SWATCHES: Array<{ id: AccentColorMode; label: string; dot: string }> = [
  { id: 'blue', label: 'Cobalt', dot: '#2563eb' },
  { id: 'slate', label: 'Monochrome', dot: '#334155' },
  { id: 'emerald', label: 'Emerald', dot: '#059669' },
  { id: 'indigo', label: 'Indigo', dot: '#4f46e5' },
  { id: 'amber', label: 'Amber', dot: '#d97706' },
];

const SURFACE_OPTIONS: Array<{ id: SurfaceStyleMode; label: string; desc: string }> = [
  { id: 'hairline', label: 'Hairline', desc: 'Crisp flat borders' },
  { id: 'soft', label: 'Soft Tint', desc: 'Gentle canvas contrast' },
  { id: 'elevated', label: 'Elevated', desc: 'Subtle card depth' },
];

const RADIUS_OPTIONS: Array<{ id: CornerRadiusMode; label: string }> = [
  { id: 'sharp', label: 'Sharp' },
  { id: 'balanced', label: 'Balanced' },
  { id: 'soft', label: 'Soft' },
];

const FONT_SCALE_OPTIONS: Array<{ id: FontScaleMode; label: string }> = [
  { id: 'sm', label: 'Compact' },
  { id: 'md', label: 'Standard' },
  { id: 'lg', label: 'Comfortable' },
];

const ENVIRONMENTS: CorporateEnvironment[] = [
  'Production',
  'Staging',
  'Disaster Recovery',
  'Air-Gapped',
];

const CLASSIFICATIONS: DataClassification[] = [
  'Public',
  'Internal',
  'Confidential',
  'Restricted',
];

function SwitchRow({
  label,
  description,
  checked,
  onToggle,
}: {
  label: string;
  description: string;
  checked: boolean;
  onToggle: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onToggle}
      role="switch"
      aria-checked={checked}
      className="w-full py-2.5 px-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/40 flex items-center justify-between gap-3 text-left transition-colors"
    >
      <div className="min-w-0">
        <div className="text-xs font-medium text-slate-900 dark:text-slate-100">{label}</div>
        <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">{description}</div>
      </div>
      <span
        className={`w-9 h-5 rounded-full p-0.5 transition-colors shrink-0 flex items-center ${
          checked ? 'ui-accent-solid justify-end' : 'bg-slate-300 dark:bg-slate-700 justify-start'
        }`}
      >
        <span className="w-4 h-4 rounded-full bg-white shadow-xs block" />
      </span>
    </button>
  );
}

export default function DashboardCustomizer({
  allTabs,
  enabledTabIds,
  onToggleTab,
  onResetTabs,
  onSelectAllTabs,
  enabledWidgetIds,
  widgetOrder,
  widgetSpans,
  onToggleWidget,
  onToggleWidgetSpan,
  onReorderWidgets,
  onResetWidgets,
  onSelectAllWidgets,
  onApplyMinimalWidgets,
  navLayout,
  onChangeNavLayout,
  canvasWidth,
  onChangeCanvasWidth,
  dashboardGrid,
  onChangeDashboardGrid,
  uiDensity,
  onChangeUiDensity,
  corporateProfile,
  onUpdateCorporateProfile,
  isDark,
  onToggleTheme,
  designConfig,
  onUpdateDesignConfig,
  onApplyDesignPreset,
  savedCustomDesigns,
  onSaveCustomDesign,
  onApplySavedCustomDesign,
  onDeleteCustomDesign,
  pinnedTabIds,
  onTogglePinTab,
  orderedCategories,
  customCategories,
  onAddCustomCategory,
  onDeleteCustomCategory,
  onMoveCategoryOrder,
  onAssignTabCategory,
  onApplyPreset,
  onResetMenuStructure,
  initialSection = 'appearance',
  isOpen,
  onClose,
}: DashboardCustomizerProps) {
  const [activeSection, setActiveSection] = useState<CustomizerSection>(initialSection);
  const [searchQuery, setSearchQuery] = useState('');
  const [newGroupName, setNewGroupName] = useState('');
  const [groupError, setGroupError] = useState<string | null>(null);
  const [customDesignName, setCustomDesignName] = useState('');
  const [designSaveError, setDesignSaveError] = useState<string | null>(null);
  const [appliedPresetId, setAppliedPresetId] = useState<string | null>(null);
  const [draggedWidgetId, setDraggedWidgetId] = useState<string | null>(null);
  const [dropTarget, setDropTarget] = useState<{ id: string; position: 'before' | 'after' } | null>(null);

  useEffect(() => {
    if (isOpen) {
      setActiveSection(initialSection);
      setGroupError(null);
      setDesignSaveError(null);
    }
  }, [isOpen, initialSection]);

  useEffect(() => {
    if (!isOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [isOpen, onClose]);

  const orderedWidgets = useMemo(() => {
    const map = new Map(ALL_DASHBOARD_WIDGETS.map((w) => [w.id, w]));
    const result: DashboardWidgetOption[] = [];
    for (const id of widgetOrder) {
      const found = map.get(id);
      if (found) {
        result.push(found);
        map.delete(id);
      }
    }
    for (const remaining of map.values()) {
      result.push(remaining);
    }
    return result;
  }, [widgetOrder]);

  if (!isOpen) return null;

  const isTabEnabled = (id: string) => enabledTabIds.includes(id) || id === 'dashboard';
  const isWidgetEnabled = (id: string) => enabledWidgetIds.includes(id);

  const filteredTabs = allTabs.filter(
    (t) =>
      t.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      (t.category && t.category.toLowerCase().includes(searchQuery.toLowerCase()))
  );

  const filteredWidgets = orderedWidgets.filter(
    (w) =>
      w.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      w.category.toLowerCase().includes(searchQuery.toLowerCase()) ||
      w.description.toLowerCase().includes(searchQuery.toLowerCase())
  );

  const moveWidgetByStep = (widgetId: string, direction: -1 | 1) => {
    const fullOrder = orderedWidgets.map((w) => w.id);
    const idx = fullOrder.indexOf(widgetId);
    const nextIdx = idx + direction;
    if (idx === -1 || nextIdx < 0 || nextIdx >= fullOrder.length) return;
    const next = [...fullOrder];
    [next[idx], next[nextIdx]] = [next[nextIdx], next[idx]];
    onReorderWidgets(next);
  };

  const handleCreateGroup = (e: React.FormEvent) => {
    e.preventDefault();
    const res = onAddCustomCategory(newGroupName);
    if (!res.ok) {
      setGroupError(res.error || 'Could not create folder.');
    } else {
      setGroupError(null);
      setNewGroupName('');
    }
  };

  const handleSaveDesign = (e: React.FormEvent) => {
    e.preventDefault();
    const res = onSaveCustomDesign(customDesignName);
    if (!res.ok) {
      setDesignSaveError(res.error || 'Enter a design name.');
    } else {
      setDesignSaveError(null);
      setCustomDesignName('');
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-950/25 backdrop-blur-[1px]"
      onClick={onClose}
    >
      <aside
        data-testid="workspace-studio-modal"
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-[460px] h-full border-l border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col overflow-hidden"
        style={{ backgroundColor: 'var(--ui-surface)' }}
      >
        {/* Header */}
        <div className="px-5 py-4 flex items-center justify-between border-b border-slate-200/80 dark:border-slate-800 shrink-0">
          <div>
            <h3 className="font-semibold text-sm text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Palette size={16} className="ui-accent-text" />
              <span>Design &amp; Workspace Studio</span>
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Changes preview live on your workspace
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Design Studio"
            className="p-1.5 text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 ui-radius-sm hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            <X size={17} />
          </button>
        </div>

        {/* Clean Segmented Tabs */}
        <div className="px-5 py-2.5 border-b border-slate-200/80 dark:border-slate-800 shrink-0 overflow-x-auto no-scrollbar">
          <div className="flex items-center gap-1">
            {(
              [
                { id: 'appearance' as const, label: 'Style', icon: Palette },
                { id: 'layout' as const, label: 'Layout', icon: Layers },
                { id: 'menu' as const, label: 'Menus', icon: Sliders },
                { id: 'widgets' as const, label: 'Widgets', icon: LayoutDashboard },
                { id: 'corporate' as const, label: 'Profile', icon: Building2 },
              ] as const
            ).map(({ id, label, icon: TabIcon }) => (
              <button
                key={id}
                type="button"
                onClick={() => setActiveSection(id)}
                className={`px-3 py-1.5 ui-radius-sm text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap ${
                  activeSection === id
                    ? 'ui-accent-soft font-semibold'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800/60'
                }`}
              >
                <TabIcon size={13} />
                <span>{label}</span>
              </button>
            ))}
          </div>
        </div>

        {/* Scrollable Studio Content */}
        <div className="flex-1 overflow-y-auto custom-scrollbar p-5 space-y-6">
          {/* TAB 1: APPEARANCE & DESIGN PRESETS */}
          {activeSection === 'appearance' && (
            <div className="space-y-6">
              {/* Theme Mode */}
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Color Mode
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    onClick={() => isDark && onToggleTheme()}
                    className={`py-2.5 px-3 ui-radius-sm border text-xs font-medium flex items-center justify-center gap-2 transition-colors ${
                      !isDark
                        ? 'ui-accent-soft ui-accent-border font-semibold'
                        : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/50'
                    }`}
                  >
                    <Sun size={14} />
                    <span>Light</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => !isDark && onToggleTheme()}
                    className={`py-2.5 px-3 ui-radius-sm border text-xs font-medium flex items-center justify-center gap-2 transition-colors ${
                      isDark
                        ? 'ui-accent-soft ui-accent-border font-semibold'
                        : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/50'
                    }`}
                  >
                    <Moon size={14} />
                    <span>Dark</span>
                  </button>
                </div>
              </div>

              {/* Accent Color Swatches */}
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Accent Color
                </div>
                <div className="grid grid-cols-5 gap-1.5">
                  {ACCENT_SWATCHES.map((swatch) => {
                    const active = designConfig.accentColor === swatch.id;
                    return (
                      <button
                        key={swatch.id}
                        type="button"
                        onClick={() => onUpdateDesignConfig({ accentColor: swatch.id })}
                        className={`py-2 px-1.5 ui-radius-sm border flex flex-col items-center gap-1.5 transition-colors ${
                          active
                            ? 'ui-accent-soft ui-accent-border'
                            : 'border-slate-200/80 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50'
                        }`}
                      >
                        <span
                          className="w-4 h-4 rounded-full ring-2 ring-white dark:ring-slate-900 shadow-xs"
                          style={{ backgroundColor: swatch.dot }}
                        />
                        <span className="text-[11px] font-medium text-slate-700 dark:text-slate-300 truncate max-w-full">
                          {swatch.label}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Surface Style */}
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Surface Style
                </div>
                <div className="grid grid-cols-3 gap-2">
                  {SURFACE_OPTIONS.map((opt) => {
                    const active = designConfig.surfaceStyle === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => onUpdateDesignConfig({ surfaceStyle: opt.id })}
                        className={`p-2.5 ui-radius-sm border text-left transition-colors ${
                          active
                            ? 'ui-accent-soft ui-accent-border'
                            : 'border-slate-200/80 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/40'
                        }`}
                      >
                        <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                          {opt.label}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                          {opt.desc}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Corner Geometry & Typography Scale */}
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                    Corners
                  </div>
                  <div className="grid grid-cols-3 gap-1 p-1 bg-slate-100 dark:bg-slate-900/70 ui-radius-sm">
                    {RADIUS_OPTIONS.map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => onUpdateDesignConfig({ cornerRadius: opt.id })}
                        className={`py-1.5 px-1.5 rounded text-[11px] font-medium transition-colors ${
                          designConfig.cornerRadius === opt.id
                            ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                            : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                        }`}
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="space-y-2">
                  <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                    Text Size
                  </div>
                  <div className="grid grid-cols-3 gap-1 p-1 bg-slate-100 dark:bg-slate-900/70 ui-radius-sm">
                    {FONT_SCALE_OPTIONS.map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => onUpdateDesignConfig({ fontScale: opt.id })}
                        className={`py-1.5 px-1 rounded text-[11px] font-medium transition-colors ${
                          designConfig.fontScale === opt.id
                            ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                            : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                        }`}
                      >
                        {opt.label === 'Comfortable' ? 'Large' : opt.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* Spacing Density */}
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Spacing &amp; Breathing Room
                </div>
                <div className="grid grid-cols-3 gap-1.5 p-1 bg-slate-100 dark:bg-slate-900/70 ui-radius-sm">
                  {(
                    [
                      { id: 'airy' as const, label: 'Airy' },
                      { id: 'standard' as const, label: 'Balanced' },
                      { id: 'compact' as const, label: 'Compact' },
                    ] as const
                  ).map(({ id, label }) => (
                    <button
                      key={id}
                      type="button"
                      onClick={() => onChangeUiDensity(id)}
                      className={`py-1.5 px-2 rounded text-xs font-medium transition-colors ${
                        uiDensity === id
                          ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                          : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              {/* One-Click Design Presets */}
              <div className="space-y-2.5 pt-3 border-t border-slate-200/80 dark:border-slate-800">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  One-Click Design Presets
                </div>
                <div className="space-y-2">
                  {DESIGN_PRESETS.map((preset) => (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() => {
                        onApplyDesignPreset(preset);
                        if (preset.recommendedWidgets && onApplyMinimalWidgets) {
                          onApplyMinimalWidgets(preset.recommendedWidgets);
                        }
                        setAppliedPresetId(preset.id);
                      }}
                      className="w-full p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 hover:border-slate-400/70 dark:hover:border-slate-600 text-left flex items-start justify-between gap-3 transition-colors"
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                          {preset.name}
                        </div>
                        <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 leading-relaxed">
                          {preset.description}
                        </p>
                      </div>
                      <span className="text-[11px] font-medium ui-accent-text shrink-0 whitespace-nowrap mt-0.5">
                        {appliedPresetId === preset.id ? 'Applied' : 'Apply'}
                      </span>
                    </button>
                  ))}
                </div>
              </div>

              {/* Save My Custom Design */}
              <div className="space-y-2.5 pt-3 border-t border-slate-200/80 dark:border-slate-800">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Saved Personal Designs
                </div>
                <form onSubmit={handleSaveDesign} className="flex items-center gap-2">
                  <input
                    type="text"
                    value={customDesignName}
                    onChange={(e) => {
                      setCustomDesignName(e.target.value);
                      if (designSaveError) setDesignSaveError(null);
                    }}
                    placeholder="Save current look (e.g. Morning Focus)..."
                    className="flex-1 px-3 py-1.5 bg-slate-50 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800 ui-radius-sm text-xs text-slate-800 dark:text-slate-200 focus:outline-none focus:border-slate-400"
                  />
                  <button
                    type="submit"
                    className="px-3 py-1.5 ui-radius-sm ui-accent-solid text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
                  >
                    <BookmarkPlus size={13} />
                    <span>Save</span>
                  </button>
                </form>
                {designSaveError && <p className="text-[11px] text-red-500">{designSaveError}</p>}

                {savedCustomDesigns.length > 0 && (
                  <div className="space-y-1.5">
                    {savedCustomDesigns.map((saved) => (
                      <div
                        key={saved.id}
                        className="px-3 py-2 ui-radius-sm border border-slate-200/80 dark:border-slate-800 flex items-center justify-between gap-2 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="font-medium text-slate-800 dark:text-slate-200 truncate">
                            {saved.name}
                          </div>
                          <div className="text-[11px] text-slate-400">
                            {saved.design.accentColor} · {saved.design.surfaceStyle} · {saved.navLayout}
                          </div>
                        </div>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <button
                            type="button"
                            onClick={() => onApplySavedCustomDesign(saved)}
                            className="px-2 py-1 ui-radius-sm ui-accent-soft text-[11px] font-semibold"
                          >
                            Load
                          </button>
                          <button
                            type="button"
                            onClick={() => onDeleteCustomDesign(saved.id)}
                            aria-label={`Delete ${saved.name}`}
                            className="p-1 text-slate-400 hover:text-red-500"
                          >
                            <Trash2 size={13} />
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 2: LAYOUT & PROGRESSIVE DISCLOSURE */}
          {activeSection === 'layout' && (
            <div className="space-y-6">
              {/* Navigation Style */}
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Navigation Style
                </div>
                <div className="grid grid-cols-3 gap-2">
                  {(
                    [
                      { id: 'sidebar' as const, label: 'Sidebar', icon: PanelLeft },
                      { id: 'rail' as const, label: 'Icon Rail', icon: Columns2 },
                      { id: 'topbar' as const, label: 'Top Bar', icon: PanelTop },
                    ] as const
                  ).map(({ id, label, icon: Icon }) => (
                    <button
                      key={id}
                      type="button"
                      onClick={() => onChangeNavLayout(id)}
                      className={`p-3 ui-radius-sm border flex flex-col items-center gap-1.5 text-xs font-medium transition-colors ${
                        navLayout === id
                          ? 'ui-accent-soft ui-accent-border font-semibold'
                          : 'border-slate-200/80 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/40'
                      }`}
                    >
                      <Icon size={16} />
                      <span>{label}</span>
                    </button>
                  ))}
                </div>
              </div>

              {/* Canvas Width & Grid */}
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Content Width
                </div>
                <div className="grid grid-cols-3 gap-1.5 p-1 bg-slate-100 dark:bg-slate-900/70 ui-radius-sm">
                  {(
                    [
                      { id: 'focused' as const, label: 'Focused' },
                      { id: 'wide' as const, label: 'Wide' },
                      { id: 'full' as const, label: 'Full Width' },
                    ] as const
                  ).map(({ id, label }) => (
                    <button
                      key={id}
                      type="button"
                      onClick={() => onChangeCanvasWidth(id)}
                      className={`py-1.5 px-2 rounded text-xs font-medium transition-colors ${
                        canvasWidth === id
                          ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                          : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Dashboard Columns
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    onClick={() => onChangeDashboardGrid('expansive')}
                    className={`p-3 ui-radius-sm border text-left transition-colors ${
                      dashboardGrid === 'expansive'
                        ? 'ui-accent-soft ui-accent-border'
                        : 'border-slate-200/80 dark:border-slate-800 text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    <div className="text-xs font-semibold flex items-center gap-1.5 text-slate-900 dark:text-slate-100">
                      <Maximize2 size={13} />
                      <span>2-Column Grid</span>
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                      Side-by-side panels
                    </div>
                  </button>
                  <button
                    type="button"
                    onClick={() => onChangeDashboardGrid('single')}
                    className={`p-3 ui-radius-sm border text-left transition-colors ${
                      dashboardGrid === 'single'
                        ? 'ui-accent-soft ui-accent-border'
                        : 'border-slate-200/80 dark:border-slate-800 text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    <div className="text-xs font-semibold flex items-center gap-1.5 text-slate-900 dark:text-slate-100">
                      <Minimize2 size={13} />
                      <span>Single Column</span>
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                      Focused reading flow
                    </div>
                  </button>
                </div>
              </div>

              {/* Simplicity & Progressive Disclosure Controls */}
              <div className="space-y-2 pt-3 border-t border-slate-200/80 dark:border-slate-800">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Visual Simplicity Controls
                </div>
                <div className="space-y-2">
                  <SwitchRow
                    label="Accordion Sidebar Menu"
                    description="Keep only one menu category open at a time"
                    checked={designConfig.sidebarAccordion}
                    onToggle={() =>
                      onUpdateDesignConfig({ sidebarAccordion: !designConfig.sidebarAccordion })
                    }
                  />
                  <SwitchRow
                    label="Minimalist Chrome"
                    description="Hide module counters and secondary borders"
                    checked={designConfig.minimalMode}
                    onToggle={() =>
                      onUpdateDesignConfig({ minimalMode: !designConfig.minimalMode })
                    }
                  />
                  <SwitchRow
                    label="Always Show Widget Headers"
                    description="Keep drag and resize bars visible above every widget"
                    checked={designConfig.showWidgetHeaders}
                    onToggle={() =>
                      onUpdateDesignConfig({ showWidgetHeaders: !designConfig.showWidgetHeaders })
                    }
                  />
                  <SwitchRow
                    label="Always Expand SLA Timers"
                    description="Pin MTTD & MTTR countdowns open even when nominal"
                    checked={designConfig.showSlaBanner}
                    onToggle={() =>
                      onUpdateDesignConfig({ showSlaBanner: !designConfig.showSlaBanner })
                    }
                  />
                  <SwitchRow
                    label="Pinned Shortcuts Strip"
                    description="Display pinned workflow buttons under the overview"
                    checked={designConfig.showQuickLaunch}
                    onToggle={() =>
                      onUpdateDesignConfig({ showQuickLaunch: !designConfig.showQuickLaunch })
                    }
                  />
                  <SwitchRow
                    label="Top Governance Banner"
                    description="Show organization classification and live UTC clock"
                    checked={corporateProfile.showClassificationBar}
                    onToggle={() =>
                      onUpdateCorporateProfile({
                        showClassificationBar: !corporateProfile.showClassificationBar,
                      })
                    }
                  />
                </div>
              </div>

              {/* Role-Based Module Presets */}
              <div className="space-y-2.5 pt-3 border-t border-slate-200/80 dark:border-slate-800">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Role-Based Workspace Presets
                </div>
                <div className="space-y-2">
                  {WORKSPACE_PRESETS.map((preset) => (
                    <div
                      key={preset.id}
                      className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 flex items-center justify-between gap-3"
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                          {preset.name}{' '}
                          <span className="font-mono font-normal text-slate-400">
                            · {preset.enabledTabIds.length}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                          {preset.description}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => {
                          onApplyPreset(preset);
                          setAppliedPresetId(preset.id);
                        }}
                        className="px-2.5 py-1.5 ui-radius-sm ui-accent-soft text-xs font-semibold shrink-0 whitespace-nowrap"
                      >
                        {appliedPresetId === preset.id ? 'Active' : 'Use'}
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* TAB 3: MENUS & CUSTOM FOLDERS */}
          {activeSection === 'menu' && (
            <div className="space-y-5 text-xs">
              {/* Custom Folder Builder */}
              <div className="space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-800 dark:text-slate-200">
                    Menu Groups
                  </span>
                  <span className="text-[11px] font-mono tabular-nums text-slate-400">
                    {orderedCategories.length} groups
                  </span>
                </div>

                <form onSubmit={handleCreateGroup} className="flex items-center gap-2">
                  <input
                    type="text"
                    value={newGroupName}
                    onChange={(e) => {
                      setNewGroupName(e.target.value);
                      if (groupError) setGroupError(null);
                    }}
                    placeholder="New folder (e.g. Daily Triage)..."
                    className="flex-1 px-3 py-1.5 bg-slate-50 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800 ui-radius-sm text-xs text-slate-800 dark:text-slate-200 focus:outline-none focus:border-slate-400"
                  />
                  <button
                    type="submit"
                    className="px-3 py-1.5 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center gap-1 whitespace-nowrap shrink-0"
                  >
                    <FolderPlus size={13} />
                    <span>Add</span>
                  </button>
                </form>
                {groupError && <p className="text-[11px] text-red-500">{groupError}</p>}

                <div className="space-y-1 max-h-48 overflow-y-auto custom-scrollbar pr-1">
                  {orderedCategories.map((cat, idx) => {
                    const isCustom = customCategories.includes(cat);
                    const count = allTabs.filter((t) => t.category === cat).length;
                    return (
                      <div
                        key={cat}
                        className="flex items-center justify-between gap-2 px-2.5 py-1.5 ui-radius-sm border border-slate-200/70 dark:border-slate-800"
                      >
                        <div className="min-w-0 truncate">
                          <span className="font-medium text-slate-800 dark:text-slate-200">{cat}</span>
                          <span className="ml-1.5 text-[11px] font-mono text-slate-400 tabular-nums">
                            {count}
                          </span>
                        </div>
                        <div className="flex items-center gap-0.5 shrink-0">
                          <button
                            type="button"
                            disabled={idx === 0}
                            onClick={() => onMoveCategoryOrder(cat, -1)}
                            aria-label={`Move ${cat} up`}
                            className="p-1 rounded text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 disabled:opacity-30"
                          >
                            <ArrowUp size={12} />
                          </button>
                          <button
                            type="button"
                            disabled={idx === orderedCategories.length - 1}
                            onClick={() => onMoveCategoryOrder(cat, 1)}
                            aria-label={`Move ${cat} down`}
                            className="p-1 rounded text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 disabled:opacity-30"
                          >
                            <ArrowDown size={12} />
                          </button>
                          {isCustom && (
                            <button
                              type="button"
                              onClick={() => onDeleteCustomCategory(cat)}
                              aria-label={`Delete ${cat}`}
                              className="p-1 rounded text-slate-400 hover:text-red-500"
                            >
                              <Trash2 size={12} />
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Modules Visibility & Pinning */}
              <div className="space-y-2.5 pt-3 border-t border-slate-200/80 dark:border-slate-800">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-800 dark:text-slate-200">
                    Visible Modules ({enabledTabIds.length}/{allTabs.length})
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={onSelectAllTabs}
                      className="ui-accent-text font-medium hover:underline"
                    >
                      All
                    </button>
                    <span className="text-slate-300 dark:text-slate-700">·</span>
                    <button
                      type="button"
                      onClick={onResetTabs}
                      className="text-slate-500 hover:text-slate-900 dark:hover:text-slate-200 font-medium"
                    >
                      Reset
                    </button>
                  </div>
                </div>

                <div className="relative">
                  <Search size={13} className="absolute left-2.5 top-2 text-slate-400" />
                  <input
                    type="text"
                    placeholder="Filter modules..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="w-full pl-8 pr-3 py-1.5 bg-slate-50 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800 ui-radius-sm text-xs text-slate-800 dark:text-slate-200 focus:outline-none focus:border-slate-400"
                  />
                </div>

                <div className="space-y-1.5 max-h-[340px] overflow-y-auto custom-scrollbar pr-1">
                  {filteredTabs.map((tab) => {
                    const Icon = tab.icon;
                    const enabled = isTabEnabled(tab.id);
                    const isDashboard = tab.id === 'dashboard';
                    const isPinned = pinnedTabIds.includes(tab.id);
                    const currentCat = tab.category || tab.defaultCategory || 'Utilities & System';

                    return (
                      <div
                        key={tab.id}
                        className={`p-2 ui-radius-sm border flex items-center justify-between gap-2 transition-colors ${
                          enabled
                            ? 'border-slate-200/80 dark:border-slate-800'
                            : 'border-slate-200/50 dark:border-slate-800/50 opacity-55'
                        }`}
                      >
                        <div className="flex items-center gap-2 min-w-0 flex-1">
                          <Icon size={14} className="text-slate-500 dark:text-slate-400 shrink-0" />
                          <span className="font-medium text-slate-800 dark:text-slate-200 truncate">
                            {tab.name}
                          </span>
                        </div>

                        <div className="flex items-center gap-1 shrink-0">
                          {tab.id !== 'secmon' && (
                            <select
                              aria-label={`Assign group for ${tab.name}`}
                              value={currentCat}
                              onChange={(e) =>
                                onAssignTabCategory(
                                  tab.id,
                                  e.target.value,
                                  tab.defaultCategory || currentCat
                                )
                              }
                              className="max-w-[115px] px-1.5 py-1 ui-radius-sm bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-[11px] text-slate-600 dark:text-slate-300 focus:outline-none"
                            >
                              {orderedCategories
                                .filter((c) => c !== 'Security Monitoring Service')
                                .map((c) => (
                                  <option key={c} value={c}>
                                    {c}
                                  </option>
                                ))}
                            </select>
                          )}

                          <button
                            type="button"
                            onClick={() => onTogglePinTab(tab.id)}
                            title={isPinned ? 'Unpin' : 'Pin'}
                            aria-label={isPinned ? `Unpin ${tab.name}` : `Pin ${tab.name}`}
                            className={`p-1 ui-radius-sm transition-colors ${
                              isPinned
                                ? 'text-amber-500'
                                : 'text-slate-400 hover:text-amber-500'
                            }`}
                          >
                            <Star size={12} className={isPinned ? 'fill-amber-500' : ''} />
                          </button>

                          {!isDashboard && (
                            <button
                              type="button"
                              onClick={() => onToggleTab(tab.id)}
                              title={enabled ? 'Hide from menu' : 'Show in menu'}
                              aria-label={enabled ? `Hide ${tab.name}` : `Show ${tab.name}`}
                              className={`p-1 ui-radius-sm transition-colors ${
                                enabled
                                  ? 'ui-accent-solid'
                                  : 'bg-slate-200 dark:bg-slate-800 text-slate-400'
                              }`}
                            >
                              {enabled ? <Check size={12} /> : <EyeOff size={12} />}
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          )}

          {/* TAB 4: DASHBOARD WIDGETS */}
          {activeSection === 'widgets' && (
            <div className="space-y-4 text-xs">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <span className="font-semibold text-slate-800 dark:text-slate-200">
                  Active Widgets ({enabledWidgetIds.length}/{ALL_DASHBOARD_WIDGETS.length})
                </span>
                <div className="flex items-center gap-2">
                  {onApplyMinimalWidgets && (
                    <button
                      type="button"
                      onClick={() => onApplyMinimalWidgets(MINIMAL_WIDGET_IDS)}
                      className="ui-accent-text font-medium hover:underline"
                    >
                      Minimal 4
                    </button>
                  )}
                  <span className="text-slate-300 dark:text-slate-700">·</span>
                  <button
                    type="button"
                    onClick={onSelectAllWidgets}
                    className="text-slate-600 dark:text-slate-300 hover:underline font-medium"
                  >
                    Show All
                  </button>
                  <span className="text-slate-300 dark:text-slate-700">·</span>
                  <button
                    type="button"
                    onClick={onResetWidgets}
                    className="text-slate-500 hover:text-slate-900 dark:hover:text-slate-200 font-medium"
                  >
                    Reset
                  </button>
                </div>
              </div>

              <div className="relative">
                <Search size={13} className="absolute left-2.5 top-2 text-slate-400" />
                <input
                  type="text"
                  placeholder="Search widgets..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="w-full pl-8 pr-3 py-1.5 bg-slate-50 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800 ui-radius-sm text-xs text-slate-800 dark:text-slate-200 focus:outline-none focus:border-slate-400"
                />
              </div>

              <div className="space-y-1.5">
                {filteredWidgets.map((widget) => {
                  const enabled = isWidgetEnabled(widget.id);
                  const fullOrder = orderedWidgets.map((w) => w.id);
                  const orderIdx = fullOrder.indexOf(widget.id);
                  const isDragging = draggedWidgetId === widget.id;
                  const dropPos = dropTarget?.id === widget.id ? dropTarget.position : null;
                  const span = widgetSpans[widget.id] ?? 'full';

                  return (
                    <div
                      key={widget.id}
                      draggable
                      onDragStart={(e) => {
                        setDraggedWidgetId(widget.id);
                        e.dataTransfer.effectAllowed = 'move';
                        e.dataTransfer.setData('application/x-netsec-modal-widget', widget.id);
                      }}
                      onDragOver={(e) => {
                        if (!draggedWidgetId || draggedWidgetId === widget.id) return;
                        e.preventDefault();
                        const rect = e.currentTarget.getBoundingClientRect();
                        const pos: 'before' | 'after' =
                          e.clientY < rect.top + rect.height / 2 ? 'before' : 'after';
                        setDropTarget({ id: widget.id, position: pos });
                      }}
                      onDrop={(e) => {
                        e.preventDefault();
                        const src =
                          draggedWidgetId || e.dataTransfer.getData('application/x-netsec-modal-widget');
                        if (src && src !== widget.id && dropPos) {
                          onReorderWidgets(reorderIdList(fullOrder, src, widget.id, dropPos));
                        }
                        setDraggedWidgetId(null);
                        setDropTarget(null);
                      }}
                      onDragEnd={() => {
                        setDraggedWidgetId(null);
                        setDropTarget(null);
                      }}
                      className={`p-2.5 ui-radius-sm border flex items-center justify-between gap-2 transition-colors ${
                        enabled
                          ? 'border-slate-200/80 dark:border-slate-800'
                          : 'border-slate-200/50 dark:border-slate-800/50 opacity-55'
                      } ${isDragging ? 'opacity-40' : ''}`}
                    >
                      <div className="flex items-center gap-2 min-w-0 flex-1">
                        <GripVertical size={13} className="text-slate-400 cursor-grab shrink-0" />
                        <div className="min-w-0">
                          <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                            {widget.name}
                          </div>
                          <div className="text-[11px] text-slate-400 truncate">
                            {widget.category}
                          </div>
                        </div>
                      </div>

                      <div className="flex items-center gap-1 shrink-0">
                        <button
                          type="button"
                          onClick={() => onToggleWidgetSpan(widget.id)}
                          className="px-1.5 py-0.5 ui-radius-sm text-[10px] font-mono text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 bg-slate-100 dark:bg-slate-800"
                          title="Toggle column width"
                        >
                          {span === 'full' ? 'Full' : 'Half'}
                        </button>
                        <button
                          type="button"
                          disabled={orderIdx <= 0}
                          onClick={() => moveWidgetByStep(widget.id, -1)}
                          className="p-1 text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 disabled:opacity-30"
                        >
                          <ArrowUp size={12} />
                        </button>
                        <button
                          type="button"
                          disabled={orderIdx === fullOrder.length - 1}
                          onClick={() => moveWidgetByStep(widget.id, 1)}
                          className="p-1 text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 disabled:opacity-30"
                        >
                          <ArrowDown size={12} />
                        </button>
                        <button
                          type="button"
                          onClick={() => onToggleWidget(widget.id)}
                          className={`p-1 ui-radius-sm transition-colors ${
                            enabled
                              ? 'ui-accent-solid'
                              : 'bg-slate-200 dark:bg-slate-800 text-slate-400'
                          }`}
                        >
                          {enabled ? <Check size={12} /> : <EyeOff size={12} />}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* TAB 5: ORGANIZATION PROFILE */}
          {activeSection === 'corporate' && (
            <div className="space-y-5">
              <div className="space-y-1.5">
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Organization Name
                </label>
                <input
                  type="text"
                  value={corporateProfile.organizationName}
                  onChange={(e) => onUpdateCorporateProfile({ organizationName: e.target.value })}
                  className="w-full px-3 py-2 ui-radius-sm border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:border-slate-400"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Department / Security Unit
                </label>
                <input
                  type="text"
                  value={corporateProfile.department}
                  onChange={(e) => onUpdateCorporateProfile({ department: e.target.value })}
                  className="w-full px-3 py-2 ui-radius-sm border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:border-slate-400"
                />
              </div>

              <div className="space-y-2">
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Environment
                </label>
                <div className="grid grid-cols-2 gap-2">
                  {ENVIRONMENTS.map((env) => (
                    <button
                      key={env}
                      type="button"
                      onClick={() => onUpdateCorporateProfile({ environment: env })}
                      className={`px-3 py-2 ui-radius-sm border text-xs font-medium text-left transition-colors ${
                        corporateProfile.environment === env
                          ? 'ui-accent-soft ui-accent-border font-semibold'
                          : 'border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300'
                      }`}
                    >
                      {env}
                    </button>
                  ))}
                </div>
              </div>

              <div className="space-y-2">
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Classification Level
                </label>
                <div className="grid grid-cols-2 gap-2">
                  {CLASSIFICATIONS.map((level) => (
                    <button
                      key={level}
                      type="button"
                      onClick={() => onUpdateCorporateProfile({ classification: level })}
                      className={`px-3 py-2 ui-radius-sm border text-xs font-medium text-left transition-colors ${
                        corporateProfile.classification === level
                          ? 'ui-accent-soft ui-accent-border font-semibold'
                          : 'border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300'
                      }`}
                    >
                      {level}
                    </button>
                  ))}
                </div>
              </div>

              <SwitchRow
                label="UTC Reference Clock"
                description="Use UTC timestamps in the governance banner"
                checked={corporateProfile.utcClock}
                onToggle={() => onUpdateCorporateProfile({ utcClock: !corporateProfile.utcClock })}
              />
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="px-5 py-3 border-t border-slate-200/80 dark:border-slate-800 flex items-center justify-between gap-3 shrink-0">
          <button
            type="button"
            onClick={onResetMenuStructure}
            className="text-xs font-medium text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 inline-flex items-center gap-1.5 transition-colors"
          >
            <RotateCcw size={13} />
            <span>Reset to Minimalist Default</span>
          </button>

          <button
            type="button"
            onClick={onClose}
            className="px-4 py-1.5 ui-radius-sm ui-accent-solid text-xs font-semibold transition-colors"
          >
            Done
          </button>
        </div>
      </aside>
    </div>
  );
}
