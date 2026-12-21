import React, { useState, useMemo, useEffect } from 'react';
import {
  Settings2,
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
} from 'lucide-react';
import { reorderIdList } from './DashboardWidgetFrame';
import {
  WORKSPACE_PRESETS,
  type NavLayoutMode,
  type CanvasWidthMode,
  type DashboardGridMode,
  type WidgetSpanMode,
  type WorkspacePreset,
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
  { id: 'siemops', name: 'SIEM Operations & Response', description: 'Live on-premise Syslog Collector health, open alerts, correlated attacks, IOC hits, silent devices, and active webhook channels.', category: 'SIEM Analytics' },
  { id: 'livethreatfeed', name: 'Live Threat Feed', description: 'Latest global security headlines, zero-day alerts, and threat advisories grounded in real-time Google Search.', category: 'Threat Intelligence' },
  { id: 'netlatency', name: 'Network Latency', description: 'Real-time ping response times (ms) to configured monitoring targets visualized with a Recharts line chart.', category: 'Telemetry & Health' },
  { id: 'threatmap', name: 'Global Threat Heatmap', description: 'Real-time D3 world map heatmap with Malware, Phishing, Botnet, Brute-Force, Web Exploit, and Scanner category filters from Abuse.ch Feodo, OpenPhish, Emerging Threats, IPsum, Blocklist.de, and CINS Army feeds.', category: 'Visualization' },
  { id: 'perfmetrics', name: 'System & Network Performance Metrics', description: 'Real-time telemetry chart for network latency (ms) and JS memory heap usage (MB) with Recharts and D3 gauges.', category: 'Telemetry & Health' },
  { id: 'metadefender', name: 'MetaDefender CDR & Multi-AV Sandbox', description: 'Content Disarm & Reconstruction (CDR) with multi-engine malware scanning for files, URLs, and hashes.', category: 'CDR & Sandbox' },
  { id: 'networkmap', name: 'Network Topology Map', description: 'Visual interactive graph of target network nodes, subnets, and active connections.', category: 'Visualization' },
  { id: 'reportgen', name: 'Executive Security Report Generator', description: 'Consolidates findings from Web Analysis, Vulnerability Scanner, WPScan, and OWASP into PDF reports.', category: 'Reporting' },
  { id: 'secmon', name: 'Security Monitoring Service', description: 'Real-time port traffic auditor & Web Notifications API anomaly alert feed.', category: 'Monitoring' },
  { id: 'threathistory', name: 'SIEM Threat History Analytics', description: 'Filterable log table of the last 50 threats stored persistently in IndexedDB.', category: 'SIEM Analytics' },
  { id: 'coretools', name: 'Quick Access Core Tools Grid', description: 'Quick access cards for OSINT, IP Calc, Nmap, ZMap, Web Analysis, and PCAP tools.', category: 'Tool Shortcuts' },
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

  // Flexible Menu & Expansive Workspace Controls
  navLayout: NavLayoutMode;
  onChangeNavLayout: (mode: NavLayoutMode) => void;
  canvasWidth: CanvasWidthMode;
  onChangeCanvasWidth: (mode: CanvasWidthMode) => void;
  dashboardGrid: DashboardGridMode;
  onChangeDashboardGrid: (mode: DashboardGridMode) => void;
  isDark: boolean;
  onToggleTheme: () => void;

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

  initialSection?: 'layout' | 'menu' | 'widgets';
  isOpen: boolean;
  onClose: () => void;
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
  navLayout,
  onChangeNavLayout,
  canvasWidth,
  onChangeCanvasWidth,
  dashboardGrid,
  onChangeDashboardGrid,
  isDark,
  onToggleTheme,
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
  initialSection = 'menu',
  isOpen,
  onClose,
}: DashboardCustomizerProps) {
  const [activeTabSection, setActiveTabSection] = useState<'layout' | 'menu' | 'widgets'>(initialSection);
  const [searchQuery, setSearchQuery] = useState('');
  const [newGroupName, setNewGroupName] = useState('');
  const [groupError, setGroupError] = useState<string | null>(null);
  const [appliedPresetId, setAppliedPresetId] = useState<string | null>(null);
  const [draggedWidgetId, setDraggedWidgetId] = useState<string | null>(null);
  const [dropTarget, setDropTarget] = useState<{ id: string; position: 'before' | 'after' } | null>(null);

  useEffect(() => {
    if (isOpen) {
      setActiveTabSection(initialSection);
      setGroupError(null);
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

  const filteredCustomizerTabs = allTabs.filter(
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
      setGroupError(res.error || 'Could not create group.');
    } else {
      setGroupError(null);
      setNewGroupName('');
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/65 backdrop-blur-xs flex items-center justify-center p-4"
      onClick={onClose}
    >
      <div
        data-testid="workspace-studio-modal"
        onClick={(e) => e.stopPropagation()}
        className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-2xl max-w-4xl w-full shadow-2xl flex flex-col max-h-[88vh] overflow-hidden"
      >
        {/* Header */}
        <div className="px-6 py-5 flex items-center justify-between border-b border-slate-200 dark:border-slate-800 shrink-0">
          <div>
            <h3 className="font-semibold text-slate-900 dark:text-slate-100 text-lg flex items-center gap-2.5">
              <Settings2 className="text-emerald-600 dark:text-emerald-400" size={20} />
              <span>Workspace &amp; Menu Studio</span>
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Configure navigation mode, canvas expansion, custom menu folders, favorites, and dashboard widget layout.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Workspace Studio"
            className="p-2 text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <X size={18} />
          </button>
        </div>

        {/* Studio Tab Bar */}
        <div className="px-6 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3 flex-wrap shrink-0 bg-slate-50/70 dark:bg-slate-900/40">
          <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-200/70 dark:bg-slate-900 border border-slate-200/80 dark:border-slate-800">
            <button
              type="button"
              onClick={() => setActiveTabSection('layout')}
              className={`px-3.5 py-1.5 rounded-md text-xs font-semibold transition-colors flex items-center gap-1.5 whitespace-nowrap ${
                activeTabSection === 'layout'
                  ? 'bg-white dark:bg-slate-800 text-emerald-700 dark:text-emerald-400 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <Layers size={14} />
              <span>Layout &amp; Presets</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTabSection('menu')}
              className={`px-3.5 py-1.5 rounded-md text-xs font-semibold transition-colors flex items-center gap-1.5 whitespace-nowrap ${
                activeTabSection === 'menu'
                  ? 'bg-white dark:bg-slate-800 text-emerald-700 dark:text-emerald-400 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <Sliders size={14} />
              <span>Menu Structure ({enabledTabIds.length}/{allTabs.length})</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTabSection('widgets')}
              className={`px-3.5 py-1.5 rounded-md text-xs font-semibold transition-colors flex items-center gap-1.5 whitespace-nowrap ${
                activeTabSection === 'widgets'
                  ? 'bg-white dark:bg-slate-800 text-emerald-700 dark:text-emerald-400 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <LayoutDashboard size={14} />
              <span>Dashboard Grid ({enabledWidgetIds.length}/{ALL_DASHBOARD_WIDGETS.length})</span>
            </button>
          </div>

          <button
            type="button"
            onClick={onToggleTheme}
            className="px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 hover:bg-slate-50 dark:hover:bg-slate-700 transition-colors"
          >
            {isDark ? <Sun size={14} /> : <Moon size={14} />}
            <span>{isDark ? 'Switch to Light' : 'Switch to Dark'}</span>
          </button>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 overflow-y-auto custom-scrollbar p-6 space-y-6">
          {/* SECTION 1: EXPANSIVE LAYOUT & ROLE PRESETS */}
          {activeTabSection === 'layout' && (
            <div className="space-y-6">
              {/* Navigation Mode Cards */}
              <div className="space-y-2.5">
                <div className="flex items-center justify-between">
                  <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Navigation Shell Structure
                  </h4>
                  <span className="text-xs text-slate-500 dark:text-slate-400">
                    Switch anytime without losing menu customization
                  </span>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  {(
                    [
                      {
                        id: 'sidebar' as const,
                        title: 'Expanded Sidebar',
                        desc: 'Resizable left rail with inline filter, pinned favorites, and collapsible groups.',
                        icon: PanelLeft,
                      },
                      {
                        id: 'rail' as const,
                        title: 'Compact Icon Rail',
                        desc: 'Slim 68px icon strip with instant category flyout drawers for wider views.',
                        icon: Columns2,
                      },
                      {
                        id: 'topbar' as const,
                        title: 'Top Ribbon Bar',
                        desc: 'Horizontal category dropdown bar delivering 100% edge-to-edge workspace width.',
                        icon: PanelTop,
                      },
                    ] as const
                  ).map(({ id, title, desc, icon: Icon }) => {
                    const selected = navLayout === id;
                    return (
                      <button
                        key={id}
                        type="button"
                        onClick={() => onChangeNavLayout(id)}
                        className={`p-4 rounded-xl border text-left transition-all space-y-2 ${
                          selected
                            ? 'bg-emerald-500/10 border-emerald-500/50 text-slate-900 dark:text-slate-100'
                            : 'bg-slate-50/70 dark:bg-slate-900/50 border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700 text-slate-700 dark:text-slate-300'
                        }`}
                      >
                        <div className="flex items-center justify-between">
                          <div className={`p-2 rounded-lg ${selected ? 'bg-emerald-600 text-white' : 'bg-slate-200/80 dark:bg-slate-800 text-slate-500 dark:text-slate-400'}`}>
                            <Icon size={16} />
                          </div>
                          {selected && (
                            <span className="text-[11px] font-semibold text-emerald-600 dark:text-emerald-400 flex items-center gap-1">
                              <Check size={13} /> Active
                            </span>
                          )}
                        </div>
                        <div>
                          <div className="font-semibold text-sm">{title}</div>
                          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 leading-relaxed">
                            {desc}
                          </p>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Canvas Width & Dashboard Grid */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-200/80 dark:border-slate-800/80">
                <div className="space-y-2.5">
                  <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Content Canvas Expansion
                  </h4>
                  <div className="grid grid-cols-3 gap-2">
                    {(
                      [
                        { id: 'focused' as const, label: 'Focused', sub: '1152px' },
                        { id: 'wide' as const, label: 'Wide', sub: '1480px' },
                        { id: 'full' as const, label: 'Full Bleed', sub: '100% fluid' },
                      ] as const
                    ).map(({ id, label, sub }) => (
                      <button
                        key={id}
                        type="button"
                        onClick={() => onChangeCanvasWidth(id)}
                        className={`p-3 rounded-xl border text-left transition-colors ${
                          canvasWidth === id
                            ? 'bg-emerald-500/10 border-emerald-500/50 text-emerald-700 dark:text-emerald-300'
                            : 'bg-slate-50 dark:bg-slate-900/50 border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:border-slate-300 dark:hover:border-slate-700'
                        }`}
                      >
                        <div className="text-xs font-semibold">{label}</div>
                        <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-0.5">
                          {sub}
                        </div>
                      </button>
                    ))}
                  </div>
                </div>

                <div className="space-y-2.5">
                  <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Dashboard Multi-Column Grid
                  </h4>
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => onChangeDashboardGrid('expansive')}
                      className={`p-3 rounded-xl border text-left transition-colors ${
                        dashboardGrid === 'expansive'
                          ? 'bg-emerald-500/10 border-emerald-500/50 text-emerald-700 dark:text-emerald-300'
                          : 'bg-slate-50 dark:bg-slate-900/50 border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:border-slate-300 dark:hover:border-slate-700'
                      }`}
                    >
                      <div className="text-xs font-semibold flex items-center gap-1.5">
                        <Maximize2 size={13} />
                        <span>Expansive 2-Column</span>
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        Side-by-side telemetry on wide screens
                      </div>
                    </button>

                    <button
                      type="button"
                      onClick={() => onChangeDashboardGrid('single')}
                      className={`p-3 rounded-xl border text-left transition-colors ${
                        dashboardGrid === 'single'
                          ? 'bg-emerald-500/10 border-emerald-500/50 text-emerald-700 dark:text-emerald-300'
                          : 'bg-slate-50 dark:bg-slate-900/50 border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:border-slate-300 dark:hover:border-slate-700'
                      }`}
                    >
                      <div className="text-xs font-semibold flex items-center gap-1.5">
                        <Minimize2 size={13} />
                        <span>Single Stack</span>
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        Full-width vertical stream
                      </div>
                    </button>
                  </div>
                </div>
              </div>

              {/* Role-Based Workspace Presets */}
              <div className="space-y-3 pt-2 border-t border-slate-200/80 dark:border-slate-800/80">
                <div>
                  <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Role-Based Workspace Presets
                  </h4>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Instantly tailor visible modules, pinned favorites, and navigation geometry to your current workflow.
                  </p>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  {WORKSPACE_PRESETS.map((preset) => (
                    <div
                      key={preset.id}
                      className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/50 flex flex-col justify-between gap-3"
                    >
                      <div>
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                            {preset.name}
                          </span>
                          <span className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                            {preset.enabledTabIds.length} tools
                          </span>
                        </div>
                        <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 leading-relaxed">
                          {preset.description}
                        </p>
                      </div>
                      <div className="flex items-center justify-between pt-2 border-t border-slate-200/70 dark:border-slate-800/70">
                        <span className="text-[11px] text-slate-500 dark:text-slate-400">
                          {preset.navLayout === 'sidebar'
                            ? 'Sidebar'
                            : preset.navLayout === 'rail'
                            ? 'Icon Rail'
                            : 'Top Ribbon'}{' '}
                          · {preset.canvasWidth === 'full' ? 'Full Bleed' : 'Wide'}
                        </span>
                        <button
                          type="button"
                          onClick={() => {
                            onApplyPreset(preset);
                            setAppliedPresetId(preset.id);
                          }}
                          className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition-colors"
                        >
                          {appliedPresetId === preset.id ? 'Applied' : 'Apply Preset'}
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* SECTION 2: FULL MENU STRUCTURE BUILDER */}
          {activeTabSection === 'menu' && (
            <div className="space-y-6 text-xs">
              {/* Custom Menu Group Creator & Category Ordering */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
                <div className="lg:col-span-5 space-y-3">
                  <div className="flex items-center justify-between">
                    <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Menu Groups &amp; Order
                    </h4>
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
                      placeholder="New custom folder (e.g. Daily Triage)..."
                      className="flex-1 px-3 py-2 bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg text-xs text-slate-800 dark:text-slate-200 focus:outline-none focus:border-emerald-500"
                    />
                    <button
                      type="submit"
                      className="px-3 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0"
                    >
                      <FolderPlus size={14} />
                      <span>Add</span>
                    </button>
                  </form>
                  {groupError && (
                    <p className="text-[11px] text-red-500">{groupError}</p>
                  )}

                  <div className="space-y-1.5 max-h-72 overflow-y-auto custom-scrollbar pr-1">
                    {orderedCategories.map((cat, idx) => {
                      const isCustom = customCategories.includes(cat);
                      const count = allTabs.filter((t) => t.category === cat).length;
                      return (
                        <div
                          key={cat}
                          className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/50"
                        >
                          <div className="min-w-0">
                            <div className="font-medium text-slate-800 dark:text-slate-200 truncate">
                              {cat}
                            </div>
                            <div className="text-[11px] text-slate-400 font-mono tabular-nums">
                              {count} {count === 1 ? 'module' : 'modules'}
                              {isCustom ? ' · Custom' : ''}
                            </div>
                          </div>
                          <div className="flex items-center gap-0.5 shrink-0">
                            <button
                              type="button"
                              disabled={idx === 0}
                              onClick={() => onMoveCategoryOrder(cat, -1)}
                              aria-label={`Move ${cat} up`}
                              className="p-1 rounded text-slate-400 hover:text-emerald-500 hover:bg-slate-200 dark:hover:bg-slate-800 disabled:opacity-30"
                            >
                              <ArrowUp size={13} />
                            </button>
                            <button
                              type="button"
                              disabled={idx === orderedCategories.length - 1}
                              onClick={() => onMoveCategoryOrder(cat, 1)}
                              aria-label={`Move ${cat} down`}
                              className="p-1 rounded text-slate-400 hover:text-emerald-500 hover:bg-slate-200 dark:hover:bg-slate-800 disabled:opacity-30"
                            >
                              <ArrowDown size={13} />
                            </button>
                            {isCustom && (
                              <button
                                type="button"
                                onClick={() => onDeleteCustomCategory(cat)}
                                aria-label={`Delete ${cat}`}
                                title="Delete custom group (tools return to default group)"
                                className="p-1 rounded text-slate-400 hover:text-red-500 hover:bg-red-500/10"
                              >
                                <Trash2 size={13} />
                              </button>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>

                {/* Right Pane: Module Visibility, Pinning & Group Reassignment */}
                <div className="lg:col-span-7 space-y-3">
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Modules, Pins &amp; Group Assignment
                    </h4>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={onSelectAllTabs}
                        className="px-2.5 py-1 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 rounded-md font-semibold hover:bg-emerald-500/20 transition-colors"
                      >
                        Enable All
                      </button>
                      <button
                        type="button"
                        onClick={onResetTabs}
                        className="px-2.5 py-1 bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 rounded-md font-semibold hover:bg-slate-200 dark:hover:bg-slate-700 transition-colors"
                      >
                        Reset Visibility
                      </button>
                    </div>
                  </div>

                  <div className="relative">
                    <Search size={14} className="absolute left-3 top-2.5 text-slate-400" />
                    <input
                      type="text"
                      placeholder="Filter modules by name or group..."
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      className="w-full pl-9 pr-3 py-2 bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-800 dark:text-slate-200 focus:outline-none focus:border-emerald-500"
                    />
                  </div>

                  <div className="space-y-1.5 max-h-80 overflow-y-auto custom-scrollbar pr-1">
                    {filteredCustomizerTabs.map((tab) => {
                      const Icon = tab.icon;
                      const enabled = isTabEnabled(tab.id);
                      const isDashboard = tab.id === 'dashboard';
                      const isPinned = pinnedTabIds.includes(tab.id);
                      const currentCat = tab.category || tab.defaultCategory || 'Utilities & System';

                      return (
                        <div
                          key={tab.id}
                          className={`p-2.5 rounded-xl border flex items-center justify-between gap-2.5 transition-colors ${
                            enabled
                              ? 'bg-white dark:bg-slate-900/70 border-slate-200 dark:border-slate-800'
                              : 'bg-slate-50 dark:bg-slate-900/30 border-slate-200/70 dark:border-slate-800/60 opacity-60'
                          }`}
                        >
                          <div className="flex items-center gap-2.5 min-w-0 flex-1">
                            <div
                              className={`p-1.5 rounded-lg shrink-0 ${
                                enabled
                                  ? 'text-emerald-600 dark:text-emerald-400 bg-emerald-500/10'
                                  : 'text-slate-400 bg-slate-200 dark:bg-slate-800'
                              }`}
                            >
                              <Icon size={15} />
                            </div>
                            <span className="font-medium text-slate-800 dark:text-slate-200 truncate">
                              {tab.name}
                            </span>
                          </div>

                          <div className="flex items-center gap-1.5 shrink-0">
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
                                className="max-w-[140px] px-2 py-1 rounded-md bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-[11px] text-slate-700 dark:text-slate-300 focus:outline-none focus:border-emerald-500"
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
                              title={isPinned ? 'Unpin favorite' : 'Pin to top of menu'}
                              aria-label={isPinned ? `Unpin ${tab.name}` : `Pin ${tab.name}`}
                              className={`p-1.5 rounded-md border transition-colors ${
                                isPinned
                                  ? 'bg-amber-500/12 border-amber-500/30 text-amber-500'
                                  : 'bg-slate-100 dark:bg-slate-800 border-slate-200 dark:border-slate-700 text-slate-400 hover:text-amber-500'
                              }`}
                            >
                              <Star size={12} className={isPinned ? 'fill-amber-500' : ''} />
                            </button>

                            {isDashboard ? (
                              <span className="px-2 py-1 text-[10px] font-medium text-slate-400">
                                Primary
                              </span>
                            ) : (
                              <button
                                type="button"
                                onClick={() => onToggleTab(tab.id)}
                                title={enabled ? 'Hide from menu' : 'Show in menu'}
                                aria-label={enabled ? `Hide ${tab.name}` : `Show ${tab.name}`}
                                className={`p-1.5 rounded-md border transition-colors ${
                                  enabled
                                    ? 'bg-emerald-600 text-white border-emerald-600'
                                    : 'bg-slate-200 dark:bg-slate-800 text-slate-400 border-slate-300 dark:border-slate-700'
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
            </div>
          )}

          {/* SECTION 3: DASHBOARD WIDGETS & COLUMN SPANS */}
          {activeTabSection === 'widgets' && (
            <div className="space-y-4 text-xs">
              <div className="flex items-center justify-between gap-3 flex-wrap">
                <div className="relative flex-1 min-w-[220px]">
                  <Search size={14} className="absolute left-3 top-2.5 text-slate-400" />
                  <input
                    type="text"
                    placeholder="Search dashboard widgets..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="w-full pl-9 pr-3 py-2 bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-800 dark:text-slate-200 focus:outline-none focus:border-emerald-500"
                  />
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={onSelectAllWidgets}
                    className="px-3 py-2 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 rounded-lg font-semibold hover:bg-emerald-500/20 transition-colors"
                  >
                    Enable All
                  </button>
                  <button
                    type="button"
                    onClick={onResetWidgets}
                    className="px-3 py-2 bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 rounded-lg font-semibold hover:bg-slate-200 dark:hover:bg-slate-700 transition-colors"
                  >
                    Reset Defaults
                  </button>
                </div>
              </div>

              <div className="space-y-2 max-h-96 overflow-y-auto custom-scrollbar pr-1">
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
                        e.dataTransfer.dropEffect = 'move';
                        const rect = e.currentTarget.getBoundingClientRect();
                        const pos = e.clientY < rect.top + rect.height / 2 ? 'before' : 'after';
                        if (dropTarget?.id !== widget.id || dropTarget.position !== pos) {
                          setDropTarget({ id: widget.id, position: pos });
                        }
                      }}
                      onDragLeave={(e) => {
                        if (!e.currentTarget.contains(e.relatedTarget as Node)) {
                          if (dropTarget?.id === widget.id) setDropTarget(null);
                        }
                      }}
                      onDrop={(e) => {
                        e.preventDefault();
                        if (draggedWidgetId && draggedWidgetId !== widget.id) {
                          const rect = e.currentTarget.getBoundingClientRect();
                          const pos = e.clientY < rect.top + rect.height / 2 ? 'before' : 'after';
                          onReorderWidgets(reorderIdList(fullOrder, draggedWidgetId, widget.id, pos));
                        }
                        setDraggedWidgetId(null);
                        setDropTarget(null);
                      }}
                      onDragEnd={() => {
                        setDraggedWidgetId(null);
                        setDropTarget(null);
                      }}
                      className={`relative p-3.5 rounded-xl border transition-colors flex items-center justify-between gap-3 cursor-grab active:cursor-grabbing ${
                        isDragging
                          ? 'opacity-45 ring-2 ring-emerald-500'
                          : enabled
                          ? 'bg-white dark:bg-slate-900/70 border-slate-200 dark:border-slate-800'
                          : 'bg-slate-50 dark:bg-slate-900/30 border-slate-200/70 dark:border-slate-800/60 opacity-60 hover:opacity-100'
                      }`}
                    >
                      {dropPos === 'before' && (
                        <div className="absolute -top-1.5 left-2 right-2 h-0.5 rounded-full bg-emerald-500 pointer-events-none" />
                      )}

                      <div className="flex items-start gap-2.5 min-w-0">
                        <div className="pt-0.5 text-slate-400 shrink-0">
                          <GripVertical size={15} />
                        </div>
                        <div className="space-y-0.5 min-w-0">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="text-[11px] font-mono tabular-nums text-slate-400">
                              {String(orderIdx + 1).padStart(2, '0')}
                            </span>
                            <span className="font-semibold text-slate-900 dark:text-slate-100 text-sm">
                              {widget.name}
                            </span>
                            <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                            <span className="text-xs text-slate-500 dark:text-slate-400">
                              {widget.category}
                            </span>
                          </div>
                          <p className="text-slate-500 dark:text-slate-400 text-[11px] leading-relaxed">
                            {widget.description}
                          </p>
                        </div>
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onToggleWidgetSpan(widget.id);
                          }}
                          title="Toggle Full-Row vs Half-Width in 2-Column Grid"
                          className={`px-2 py-1 rounded-md border text-[11px] font-medium transition-colors whitespace-nowrap ${
                            span === 'half'
                              ? 'bg-emerald-500/10 border-emerald-500/35 text-emerald-700 dark:text-emerald-400'
                              : 'bg-slate-100 dark:bg-slate-800 border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300'
                          }`}
                        >
                          {span === 'half' ? 'Half Width' : 'Full Row'}
                        </button>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            moveWidgetByStep(widget.id, -1);
                          }}
                          disabled={orderIdx === 0}
                          title="Move up"
                          className="p-1.5 rounded-lg text-slate-400 hover:text-emerald-500 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-30 disabled:pointer-events-none"
                        >
                          <ArrowUp size={14} />
                        </button>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            moveWidgetByStep(widget.id, 1);
                          }}
                          disabled={orderIdx === fullOrder.length - 1}
                          title="Move down"
                          className="p-1.5 rounded-lg text-slate-400 hover:text-emerald-500 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-30 disabled:pointer-events-none"
                        >
                          <ArrowDown size={14} />
                        </button>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onToggleWidget(widget.id);
                          }}
                          title={enabled ? 'Hide from Dashboard' : 'Show on Dashboard'}
                          className={`p-1.5 rounded-lg border transition-colors ${
                            enabled
                              ? 'bg-emerald-600 text-white border-emerald-600'
                              : 'bg-slate-200 dark:bg-slate-800 text-slate-400 border-slate-300 dark:border-slate-700'
                          }`}
                        >
                          {enabled ? <Check size={14} /> : <EyeOff size={14} />}
                        </button>
                      </div>

                      {dropPos === 'after' && (
                        <div className="absolute -bottom-1.5 left-2 right-2 h-0.5 rounded-full bg-emerald-500 pointer-events-none" />
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3 shrink-0 bg-slate-50/70 dark:bg-slate-900/40">
          <button
            type="button"
            onClick={() => {
              onResetMenuStructure();
              onResetTabs();
              onResetWidgets();
            }}
            className="px-3.5 py-2 rounded-lg text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-200/70 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 transition-colors"
          >
            <RotateCcw size={13} />
            <span>Reset Full Workspace</span>
          </button>

          <button
            type="button"
            onClick={onClose}
            className="px-5 py-2 bg-emerald-600 hover:bg-emerald-500 text-white font-semibold rounded-lg text-xs transition-colors"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
