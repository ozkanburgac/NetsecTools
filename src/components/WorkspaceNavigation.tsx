import React, { useState, useRef, useEffect, useMemo } from 'react';
import {
  Shield,
  Activity,
  Crosshair,
  Server,
  ShieldAlert,
  Sliders,
  Search,
  X,
  Star,
  ChevronDown,
  ChevronRight,
  PanelLeft,
  PanelLeftClose,
  PanelTop,
  Columns2,
  Maximize2,
  Minimize2,
  Sun,
  Moon,
  Lock,
  Unlock,
  Menu,
  Folder,
  ChevronsUpDown,
  LayoutGrid,
} from 'lucide-react';
import { clsx } from 'clsx';
import { twMerge } from 'tailwind-merge';
import GlobalHeaderSearch from './GlobalHeaderSearch';
import type {
  NavLayoutMode,
  CanvasWidthMode,
  DashboardGridMode,
} from '../hooks/useWorkspaceNavigation';

function cn(...inputs: (string | undefined | null | false)[]) {
  return twMerge(clsx(inputs));
}

export interface NavTabDefinition {
  id: string;
  name: string;
  category: string;
  defaultCategory: string;
  icon: React.ComponentType<{ size?: number; className?: string }>;
}

export interface SecMonBadgeState {
  isMonitoring: boolean;
  isSseConnected: boolean;
  unacknowledgedCount: number;
  unackLiveFeedCount: number;
  totalUnacknowledgedThreats: number;
  highestUnackSeverity: string | null;
  lastAccessedAtMs: number;
  newEventsSinceLastAccessCount: number;
  highestNewEventSeverity: string | null;
}

export interface WorkspaceSidebarProps {
  navLayout: NavLayoutMode;
  sidebarWidth: number;
  onResizeSidebar: (width: number) => void;
  onChangeNavLayout: (mode: NavLayoutMode) => void;
  tabs: NavTabDefinition[];
  orderedCategories: string[];
  customCategories: string[];
  activeTab: string;
  secmonActiveSection: 'asset_monitor' | 'ports' | 'alerts';
  pinnedTabIds: string[];
  collapsedCategories: string[];
  secmonState: SecMonBadgeState;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  onSelectTab: (tabId: string) => void;
  onNavigateSecmonSection: (section: 'asset_monitor' | 'ports' | 'alerts') => void;
  onTogglePinTab: (tabId: string) => void;
  onToggleCategoryCollapse: (category: string) => void;
  onExpandAllCategories: () => void;
  onCollapseAllCategories: () => void;
  onReorderCategories: (dragged: string, target: string) => void;
  onReorderTab: (draggedTabId: string, targetTabId: string) => void;
  onMoveTabToCategory: (tabId: string, category: string, defaultCategory: string) => void;
  onOpenCustomizer: (initialSection?: 'layout' | 'menu' | 'widgets') => void;
}

export function WorkspaceSidebar({
  navLayout,
  sidebarWidth,
  onResizeSidebar,
  onChangeNavLayout,
  tabs,
  orderedCategories,
  customCategories,
  activeTab,
  secmonActiveSection,
  pinnedTabIds,
  collapsedCategories,
  secmonState,
  mobileOpen,
  onCloseMobile,
  onSelectTab,
  onNavigateSecmonSection,
  onTogglePinTab,
  onToggleCategoryCollapse,
  onExpandAllCategories,
  onCollapseAllCategories,
  onReorderCategories,
  onReorderTab,
  onMoveTabToCategory,
  onOpenCustomizer,
}: WorkspaceSidebarProps) {
  const [menuFilter, setMenuFilter] = useState('');
  const [isResizing, setIsResizing] = useState(false);
  const [draggedCategory, setDraggedCategory] = useState<string | null>(null);
  const [dragOverCategory, setDragOverCategory] = useState<string | null>(null);
  const [draggedTabId, setDraggedTabId] = useState<string | null>(null);
  const [dragOverTabId, setDragOverTabId] = useState<string | null>(null);
  const [openRailCategory, setOpenRailCategory] = useState<string | null>(null);
  const railFlyoutRef = useRef<HTMLDivElement>(null);

  // Close rail flyout on outside click or Escape
  useEffect(() => {
    if (!openRailCategory) return;
    const onDown = (e: MouseEvent) => {
      if (railFlyoutRef.current && !railFlyoutRef.current.contains(e.target as Node)) {
        setOpenRailCategory(null);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpenRailCategory(null);
    };
    document.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [openRailCategory]);

  // Smooth drag-resize handler for sidebar right edge
  useEffect(() => {
    if (!isResizing) return;
    const handleMouseMove = (e: MouseEvent) => {
      onResizeSidebar(e.clientX);
    };
    const handleMouseUp = () => {
      setIsResizing(false);
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
    };
    document.body.style.cursor = 'col-resize';
    document.body.style.userSelect = 'none';
    window.addEventListener('mousemove', handleMouseMove);
    window.addEventListener('mouseup', handleMouseUp);
    return () => {
      window.removeEventListener('mousemove', handleMouseMove);
      window.removeEventListener('mouseup', handleMouseUp);
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
    };
  }, [isResizing, onResizeSidebar]);

  const filterLower = menuFilter.trim().toLowerCase();

  const visibleTabs = useMemo(() => {
    if (!filterLower) return tabs;
    return tabs.filter(
      (t) =>
        t.name.toLowerCase().includes(filterLower) ||
        t.category.toLowerCase().includes(filterLower) ||
        t.id.toLowerCase().includes(filterLower)
    );
  }, [tabs, filterLower]);

  const pinnedTabs = useMemo(() => {
    const map = new Map(tabs.map((t) => [t.id, t]));
    return pinnedTabIds
      .map((id) => map.get(id))
      .filter((t): t is NavTabDefinition => Boolean(t));
  }, [tabs, pinnedTabIds]);

  const allCollapsed =
    orderedCategories.length > 0 &&
    orderedCategories.every((c) => collapsedCategories.includes(c));

  const renderBadgeForTab = (tabId: string) => {
    if (tabId === 'dashboard' && secmonState.newEventsSinceLastAccessCount > 0) {
      return (
        <span
          data-testid="dashboard-new-events-badge"
          aria-label={`${secmonState.newEventsSinceLastAccessCount} new security events`}
          title={`${secmonState.newEventsSinceLastAccessCount} new security events since ${new Date(secmonState.lastAccessedAtMs).toLocaleTimeString([], { hour12: false })}`}
          className={cn(
            'ml-auto inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold tabular-nums shrink-0 whitespace-nowrap',
            secmonState.highestNewEventSeverity === 'Critical'
              ? 'bg-red-500/15 text-red-600 dark:text-red-400'
              : secmonState.highestNewEventSeverity === 'High'
              ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
              : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400'
          )}
        >
          {secmonState.newEventsSinceLastAccessCount > 99
            ? '99+'
            : secmonState.newEventsSinceLastAccessCount}
        </span>
      );
    }
    if (tabId === 'secmon' && secmonState.totalUnacknowledgedThreats > 0) {
      return (
        <span
          className={cn(
            'ml-auto inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold tabular-nums shrink-0',
            secmonState.highestUnackSeverity === 'Critical'
              ? 'bg-red-500/15 text-red-600 dark:text-red-400'
              : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
          )}
        >
          {secmonState.totalUnacknowledgedThreats > 99
            ? '99+'
            : secmonState.totalUnacknowledgedThreats}
        </span>
      );
    }
    return null;
  };

  // Full Expanded Sidebar Content (shared by desktop sidebar and mobile drawer)
  const renderExpandedSidebarContent = (isMobileDrawer = false) => (
    <div className="flex flex-col h-full bg-white dark:bg-[#0e1218] text-slate-900 dark:text-slate-100 select-none">
      {/* Brand Bar */}
      <div className="h-16 px-4 flex items-center justify-between border-b border-slate-200/90 dark:border-slate-800/90 shrink-0">
        <button
          type="button"
          onClick={() => {
            onSelectTab('dashboard');
            if (isMobileDrawer) onCloseMobile();
          }}
          className="flex items-center gap-2.5 text-left min-w-0 group"
        >
          <div className="w-8 h-8 rounded-lg bg-emerald-600 dark:bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-white dark:text-emerald-400 shrink-0">
            <Shield size={18} />
          </div>
          <span className="font-semibold text-[15px] tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap truncate">
            NetSec Tool
          </span>
        </button>

        <div className="flex items-center gap-1 shrink-0">
          {!isMobileDrawer ? (
            <button
              type="button"
              onClick={() => onChangeNavLayout('rail')}
              className="p-1.5 rounded-lg text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800/80 transition-colors"
              title="Collapse to compact icon rail"
              aria-label="Collapse sidebar to icon rail"
            >
              <PanelLeftClose size={17} />
            </button>
          ) : (
            <button
              type="button"
              onClick={onCloseMobile}
              className="p-1.5 rounded-lg text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800/80 transition-colors"
              aria-label="Close navigation menu"
            >
              <X size={18} />
            </button>
          )}
        </div>
      </div>

      {/* Inline Quick Filter & Expand/Collapse Controls */}
      <div className="px-3 pt-3 pb-2 space-y-2 shrink-0">
        <div className="relative">
          <Search size={13} className="absolute left-2.5 top-2.5 text-slate-400 pointer-events-none" />
          <input
            type="text"
            value={menuFilter}
            onChange={(e) => setMenuFilter(e.target.value)}
            placeholder="Filter menu tools..."
            aria-label="Filter navigation tools"
            className="w-full pl-8 pr-7 py-1.5 bg-slate-100/90 dark:bg-slate-900/90 border border-slate-200/80 dark:border-slate-800 rounded-lg text-xs text-slate-800 dark:text-slate-200 placeholder:text-slate-400 focus:outline-none focus:border-emerald-500/60 transition-colors"
          />
          {menuFilter && (
            <button
              type="button"
              onClick={() => setMenuFilter('')}
              aria-label="Clear menu filter"
              className="absolute right-2 top-2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
            >
              <X size={13} />
            </button>
          )}
        </div>

        <div className="flex items-center justify-between px-1 text-[11px] text-slate-500 dark:text-slate-400">
          <span className="tabular-nums">{visibleTabs.length} modules</span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={allCollapsed ? onExpandAllCategories : onCollapseAllCategories}
              className="hover:text-slate-900 dark:hover:text-slate-200 transition-colors inline-flex items-center gap-1"
              title={allCollapsed ? 'Expand all categories' : 'Collapse all categories'}
            >
              <ChevronsUpDown size={12} />
              {allCollapsed ? 'Expand all' : 'Collapse all'}
            </button>
          </div>
        </div>
      </div>

      {/* Scrollable Navigation Tree */}
      <nav className="flex-1 px-3 pb-4 space-y-4 overflow-y-auto custom-scrollbar" aria-label="Main navigation">
        {/* Pinned Favorites Section */}
        {!filterLower && pinnedTabs.length > 0 && (
          <div className="space-y-0.5">
            <div className="px-2 py-1 flex items-center justify-between">
              <span className="text-[11px] font-semibold text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                <Star size={11} className="text-amber-500 fill-amber-500" />
                Pinned
              </span>
              <span className="text-[10px] font-mono tabular-nums text-slate-400">
                {pinnedTabs.length}
              </span>
            </div>
            {pinnedTabs.map((tab) => {
              const Icon = tab.icon;
              const isActive = activeTab === tab.id;
              return (
                <div key={`pin-${tab.id}`} className="group/item relative flex items-center">
                  <button
                    type="button"
                    onClick={() => {
                      onSelectTab(tab.id);
                      if (isMobileDrawer) onCloseMobile();
                    }}
                    className={cn(
                      'w-full flex items-center gap-2.5 pl-2.5 pr-7 py-2 rounded-lg text-[13px] transition-colors duration-150 text-left',
                      isActive
                        ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-400 font-semibold'
                        : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-950 dark:hover:text-white font-medium'
                    )}
                  >
                    <Icon size={15} className="shrink-0 opacity-85" />
                    <span className="truncate flex-1 whitespace-nowrap">{tab.name}</span>
                    {renderBadgeForTab(tab.id)}
                  </button>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onTogglePinTab(tab.id);
                    }}
                    title="Unpin from favorites"
                    aria-label={`Unpin ${tab.name}`}
                    className="absolute right-1.5 p-1 rounded text-amber-500 opacity-0 group-hover/item:opacity-100 hover:bg-slate-200/70 dark:hover:bg-slate-700/70 transition-opacity"
                  >
                    <Star size={12} className="fill-amber-500" />
                  </button>
                </div>
              );
            })}
            <div className="pt-2 border-b border-slate-200/80 dark:border-slate-800/80" />
          </div>
        )}

        {/* Dynamic Ordered Categories (Built-in + User Custom Groups) */}
        {orderedCategories.map((cat) => {
          const categoryTabs = visibleTabs.filter((t) => t.category === cat);
          const isCustomGroup = customCategories.includes(cat);
          const isCollapsed = !filterLower && collapsedCategories.includes(cat);

          // Dedicated standalone menu block for Security Monitoring Service
          if (cat === 'Security Monitoring Service' && categoryTabs.some((t) => t.id === 'secmon')) {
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
                draggable={!filterLower}
                onDragStart={(e) => {
                  setDraggedCategory(cat);
                  e.dataTransfer.setData('application/x-netsec-category', cat);
                }}
                onDragOver={(e) => {
                  if (draggedCategory && draggedCategory !== cat) {
                    e.preventDefault();
                    setDragOverCategory(cat);
                  }
                }}
                onDragLeave={() => {
                  if (dragOverCategory === cat) setDragOverCategory(null);
                }}
                onDrop={(e) => {
                  e.preventDefault();
                  const srcCat = draggedCategory || e.dataTransfer.getData('application/x-netsec-category');
                  if (srcCat && srcCat !== cat) onReorderCategories(srcCat, cat);
                  setDraggedCategory(null);
                  setDragOverCategory(null);
                }}
                onDragEnd={() => {
                  setDraggedCategory(null);
                  setDragOverCategory(null);
                }}
                className={cn(
                  'py-2.5 px-2 rounded-xl border border-slate-200/80 dark:border-slate-800/90 bg-slate-50/70 dark:bg-slate-900/45 space-y-1 transition-colors',
                  dragOverCategory === cat && 'border-emerald-500 bg-emerald-500/5'
                )}
              >
                <button
                  type="button"
                  onClick={() => onToggleCategoryCollapse(cat)}
                  className="w-full px-1.5 py-0.5 flex items-center justify-between gap-2 text-left"
                >
                  <div className="flex items-center gap-1.5 min-w-0">
                    {isCollapsed ? (
                      <ChevronRight size={13} className="text-slate-400 shrink-0" />
                    ) : (
                      <ChevronDown size={13} className="text-slate-400 shrink-0" />
                    )}
                    <Activity size={13} className="text-emerald-600 dark:text-emerald-400 shrink-0" />
                    <span className="text-xs font-semibold tracking-tight text-slate-800 dark:text-slate-200 truncate">
                      Security Monitoring
                    </span>
                  </div>
                  <span
                    className={cn(
                      'text-[11px] font-mono tabular-nums shrink-0',
                      secmonState.isMonitoring && secmonState.isSseConnected
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : 'text-slate-400 dark:text-slate-500'
                    )}
                  >
                    {secmonState.isMonitoring && secmonState.isSseConnected ? 'Live' : 'Standby'}
                  </span>
                </button>

                {!isCollapsed && (
                  <div className="space-y-0.5 pt-0.5">
                    {secmonItems.map((item) => {
                      const ItemIcon = item.icon;
                      const isCurrent = activeTab === 'secmon' && secmonActiveSection === item.id;
                      return (
                        <button
                          key={item.id}
                          type="button"
                          data-testid={item.testId}
                          onClick={() => {
                            onNavigateSecmonSection(item.id);
                            if (isMobileDrawer) onCloseMobile();
                          }}
                          className={cn(
                            'w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-[13px] transition-colors duration-150 text-left',
                            isCurrent
                              ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-400 font-semibold'
                              : 'text-slate-600 dark:text-slate-400 hover:bg-slate-200/60 dark:hover:bg-slate-800/70 hover:text-slate-950 dark:hover:text-slate-100 font-medium'
                          )}
                        >
                          <ItemIcon size={15} className="shrink-0" />
                          <span className="truncate flex-1 whitespace-nowrap">{item.label}</span>
                          {item.showThreatCount && secmonState.totalUnacknowledgedThreats > 0 && (
                            <span
                              data-testid="secmon-tab-badge"
                              aria-label={`${secmonState.totalUnacknowledgedThreats} unacknowledged threats`}
                              className={cn(
                                'ml-auto inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono font-bold tabular-nums shrink-0 whitespace-nowrap',
                                secmonState.highestUnackSeverity === 'Critical'
                                  ? 'bg-red-500/15 text-red-600 dark:text-red-400'
                                  : secmonState.highestUnackSeverity === 'High'
                                  ? 'bg-orange-500/15 text-orange-600 dark:text-orange-400'
                                  : 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                              )}
                            >
                              {secmonState.totalUnacknowledgedThreats > 99
                                ? '99+'
                                : secmonState.totalUnacknowledgedThreats}
                            </span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          }

          if (categoryTabs.length === 0 && !isCustomGroup) return null;
          if (categoryTabs.length === 0 && filterLower) return null;

          return (
            <div
              key={cat}
              onDragOver={(e) => {
                if (draggedCategory && draggedCategory !== cat) {
                  e.preventDefault();
                  setDragOverCategory(cat);
                } else if (draggedTabId) {
                  e.preventDefault();
                  setDragOverCategory(cat);
                }
              }}
              onDragLeave={() => {
                if (dragOverCategory === cat) setDragOverCategory(null);
              }}
              onDrop={(e) => {
                e.preventDefault();
                const srcCat = draggedCategory || e.dataTransfer.getData('application/x-netsec-category');
                const srcTab = draggedTabId || e.dataTransfer.getData('application/x-netsec-nav-tab');
                if (srcCat && srcCat !== cat) {
                  onReorderCategories(srcCat, cat);
                } else if (srcTab) {
                  const tabMeta = tabs.find((t) => t.id === srcTab);
                  if (tabMeta && tabMeta.category !== cat) {
                    onMoveTabToCategory(tabMeta.id, cat, tabMeta.defaultCategory);
                  }
                }
                setDraggedCategory(null);
                setDraggedTabId(null);
                setDragOverCategory(null);
                setDragOverTabId(null);
              }}
              className={cn(
                'space-y-0.5 rounded-lg transition-colors',
                dragOverCategory === cat && 'bg-emerald-500/8 ring-1 ring-emerald-500/40 p-1'
              )}
            >
              <button
                type="button"
                draggable={!filterLower}
                onDragStart={(e) => {
                  setDraggedCategory(cat);
                  e.dataTransfer.setData('application/x-netsec-category', cat);
                }}
                onDragEnd={() => {
                  setDraggedCategory(null);
                  setDragOverCategory(null);
                }}
                onClick={() => onToggleCategoryCollapse(cat)}
                className="w-full px-2 py-1 flex items-center justify-between gap-2 text-left group/cat hover:text-slate-800 dark:hover:text-slate-200 transition-colors"
                title="Click to collapse/expand · Drag to reorder group"
              >
                <span className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-500 dark:text-slate-400 group-hover/cat:text-slate-800 dark:group-hover/cat:text-slate-200 truncate">
                  {isCollapsed ? (
                    <ChevronRight size={12} className="shrink-0 opacity-70" />
                  ) : (
                    <ChevronDown size={12} className="shrink-0 opacity-70" />
                  )}
                  {isCustomGroup && <Folder size={11} className="text-emerald-500 shrink-0" />}
                  <span className="truncate">{cat}</span>
                </span>
                <span className="text-[10px] font-mono tabular-nums text-slate-400 shrink-0">
                  {categoryTabs.length}
                </span>
              </button>

              {!isCollapsed && (
                <div className="space-y-0.5">
                  {categoryTabs.length === 0 ? (
                    <div className="px-3 py-2 text-[11px] text-slate-400 italic">
                      Drag any tool here or assign via Menu Studio
                    </div>
                  ) : (
                    categoryTabs.map((tab) => {
                      const Icon = tab.icon;
                      const isActive = activeTab === tab.id;
                      const isPinned = pinnedTabIds.includes(tab.id);
                      const isDropOver = dragOverTabId === tab.id && draggedTabId !== tab.id;

                      return (
                        <div
                          key={tab.id}
                          draggable={!filterLower}
                          onDragStart={(e) => {
                            e.stopPropagation();
                            setDraggedTabId(tab.id);
                            e.dataTransfer.setData('application/x-netsec-nav-tab', tab.id);
                          }}
                          onDragOver={(e) => {
                            if (!draggedTabId || draggedTabId === tab.id) return;
                            e.preventDefault();
                            e.stopPropagation();
                            setDragOverTabId(tab.id);
                          }}
                          onDragLeave={() => {
                            if (dragOverTabId === tab.id) setDragOverTabId(null);
                          }}
                          onDrop={(e) => {
                            e.preventDefault();
                            e.stopPropagation();
                            const srcTab = draggedTabId || e.dataTransfer.getData('application/x-netsec-nav-tab');
                            if (srcTab && srcTab !== tab.id) {
                              const srcMeta = tabs.find((t) => t.id === srcTab);
                              if (srcMeta && srcMeta.category !== tab.category) {
                                onMoveTabToCategory(srcMeta.id, tab.category, srcMeta.defaultCategory);
                              }
                              onReorderTab(srcTab, tab.id);
                            }
                            setDraggedTabId(null);
                            setDragOverTabId(null);
                            setDragOverCategory(null);
                          }}
                          onDragEnd={() => {
                            setDraggedTabId(null);
                            setDragOverTabId(null);
                            setDragOverCategory(null);
                          }}
                          className={cn(
                            'group/item relative flex items-center rounded-lg',
                            isDropOver && 'ring-1 ring-emerald-500/70 bg-emerald-500/5'
                          )}
                        >
                          <button
                            type="button"
                            data-testid={`sidebar-tab-${tab.id}`}
                            onClick={() => {
                              onSelectTab(tab.id);
                              if (isMobileDrawer) onCloseMobile();
                            }}
                            className={cn(
                              'w-full flex items-center gap-2.5 pl-2.5 pr-7 py-2 rounded-lg text-[13px] transition-colors duration-150 text-left',
                              isActive
                                ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-400 font-semibold'
                                : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-950 dark:hover:text-slate-100 font-medium'
                            )}
                          >
                            <Icon size={15} className="shrink-0 opacity-85" />
                            <span className="truncate flex-1 whitespace-nowrap">{tab.name}</span>
                            {renderBadgeForTab(tab.id)}
                          </button>

                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onTogglePinTab(tab.id);
                            }}
                            title={isPinned ? 'Unpin from favorites' : 'Pin to favorites'}
                            aria-label={isPinned ? `Unpin ${tab.name}` : `Pin ${tab.name}`}
                            className={cn(
                              'absolute right-1.5 p-1 rounded transition-opacity hover:bg-slate-200/70 dark:hover:bg-slate-700/70',
                              isPinned
                                ? 'text-amber-500 opacity-90'
                                : 'text-slate-400 opacity-0 group-hover/item:opacity-100 hover:text-amber-500'
                            )}
                          >
                            <Star size={12} className={isPinned ? 'fill-amber-500' : ''} />
                          </button>
                        </div>
                      );
                    })
                  )}
                </div>
              )}
            </div>
          );
        })}

        {visibleTabs.length === 0 && (
          <div className="px-3 py-6 text-center text-xs text-slate-400 space-y-2">
            <p>No menu items match &ldquo;{menuFilter}&rdquo;.</p>
            <button
              type="button"
              onClick={() => setMenuFilter('')}
              className="text-emerald-600 dark:text-emerald-400 font-medium hover:underline"
            >
              Clear filter
            </button>
          </div>
        )}
      </nav>

      {/* Bottom Dock: Quick Layout Modes + Menu Studio */}
      <div className="p-3 border-t border-slate-200/90 dark:border-slate-800/90 space-y-2 shrink-0">
        {!isMobileDrawer && (
          <div className="flex items-center justify-between gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200/80 dark:border-slate-800">
            {(
              [
                { mode: 'sidebar' as const, icon: PanelLeft, label: 'Sidebar' },
                { mode: 'rail' as const, icon: Columns2, label: 'Rail' },
                { mode: 'topbar' as const, icon: PanelTop, label: 'Top Bar' },
              ] as const
            ).map(({ mode, icon: ModeIcon, label }) => (
              <button
                key={mode}
                type="button"
                onClick={() => onChangeNavLayout(mode)}
                className={cn(
                  'flex-1 py-1.5 px-2 rounded-md text-[11px] font-medium flex items-center justify-center gap-1.5 transition-colors whitespace-nowrap',
                  navLayout === mode
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-xs'
                    : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                )}
                title={`Switch navigation to ${label}`}
              >
                <ModeIcon size={13} />
                <span>{label}</span>
              </button>
            ))}
          </div>
        )}

        <button
          type="button"
          onClick={() => {
            onOpenCustomizer('menu');
            if (isMobileDrawer) onCloseMobile();
          }}
          className="w-full px-3 py-2 bg-slate-100 hover:bg-slate-200/80 dark:bg-slate-800/70 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 rounded-lg text-xs font-semibold flex items-center justify-center gap-2 transition-colors border border-slate-200/80 dark:border-slate-700/70"
        >
          <Sliders size={14} />
          <span>Customize Menu &amp; Layout</span>
        </button>
      </div>
    </div>
  );

  // Compact Icon Rail (Desktop only)
  const renderIconRail = () => (
    <aside
      ref={railFlyoutRef}
      aria-label="Compact navigation rail"
      className="hidden lg:flex w-[68px] flex-col items-center bg-white dark:bg-[#0e1218] border-r border-slate-200/90 dark:border-slate-800/90 shrink-0 relative z-30"
    >
      {/* Brand + Expand */}
      <div className="h-16 w-full flex items-center justify-center border-b border-slate-200/90 dark:border-slate-800/90">
        <button
          type="button"
          onClick={() => onChangeNavLayout('sidebar')}
          title="Expand full sidebar"
          aria-label="Expand sidebar"
          className="w-9 h-9 rounded-lg bg-emerald-600 dark:bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-white dark:text-emerald-400 hover:scale-105 transition-transform"
        >
          <Shield size={18} />
        </button>
      </div>

      {/* Pinned Quick Icons */}
      <div className="flex-1 w-full py-3 px-2 flex flex-col items-center gap-1.5 overflow-y-auto custom-scrollbar">
        {pinnedTabs.map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={`rail-pin-${tab.id}`}
              type="button"
              data-testid={`sidebar-tab-${tab.id}`}
              onClick={() => {
                onSelectTab(tab.id);
                setOpenRailCategory(null);
              }}
              title={tab.name}
              aria-label={tab.name}
              className={cn(
                'relative w-10 h-10 rounded-xl flex items-center justify-center transition-colors',
                isActive
                  ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400'
                  : 'text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/80 hover:text-slate-900 dark:hover:text-white'
              )}
            >
              <Icon size={18} />
              {tab.id === 'secmon' && secmonState.totalUnacknowledgedThreats > 0 && (
                <span className="absolute -top-0.5 -right-0.5 min-w-[16px] h-4 px-1 rounded-full bg-red-600 text-white text-[9px] font-mono font-bold flex items-center justify-center tabular-nums">
                  {secmonState.totalUnacknowledgedThreats > 9 ? '9+' : secmonState.totalUnacknowledgedThreats}
                </span>
              )}
            </button>
          );
        })}

        <div className="w-7 h-px bg-slate-200 dark:bg-slate-800 my-1.5" />

        {/* Category Flyout Triggers */}
        {orderedCategories.map((cat) => {
          const catTabs = tabs.filter((t) => t.category === cat);
          if (catTabs.length === 0) return null;
          const FirstIcon = catTabs[0].icon;
          const hasActive = catTabs.some((t) => t.id === activeTab);
          const isOpen = openRailCategory === cat;

          return (
            <div key={`rail-cat-${cat}`} className="relative">
              <button
                type="button"
                onClick={() => setOpenRailCategory(isOpen ? null : cat)}
                title={`${cat} (${catTabs.length})`}
                aria-label={`Open ${cat} menu`}
                className={cn(
                  'w-10 h-10 rounded-xl flex items-center justify-center transition-colors',
                  isOpen || hasActive
                    ? 'bg-slate-100 dark:bg-slate-800 text-emerald-600 dark:text-emerald-400'
                    : 'text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/80 hover:text-slate-900 dark:hover:text-white'
                )}
              >
                <FirstIcon size={17} />
              </button>
            </div>
          );
        })}
      </div>

      {/* Floating Flyout Panel for Active Rail Category */}
      {openRailCategory && (
        <div className="fixed left-[74px] top-20 z-50 w-64 bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl shadow-2xl p-2 space-y-1 max-h-[75vh] overflow-y-auto custom-scrollbar">
          <div className="px-2.5 py-1.5 flex items-center justify-between border-b border-slate-100 dark:border-slate-800 mb-1">
            <span className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
              {openRailCategory}
            </span>
            <button
              type="button"
              onClick={() => setOpenRailCategory(null)}
              className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
            >
              <X size={13} />
            </button>
          </div>
          {tabs
            .filter((t) => t.category === openRailCategory)
            .map((tab) => {
              const Icon = tab.icon;
              const isActive = activeTab === tab.id;
              const isPinned = pinnedTabIds.includes(tab.id);
              return (
                <div key={tab.id} className="group/fly relative flex items-center">
                  <button
                    type="button"
                    onClick={() => {
                      onSelectTab(tab.id);
                      setOpenRailCategory(null);
                    }}
                    className={cn(
                      'w-full flex items-center gap-2.5 pl-2.5 pr-7 py-2 rounded-lg text-xs transition-colors text-left',
                      isActive
                        ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-400 font-semibold'
                        : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/80 font-medium'
                    )}
                  >
                    <Icon size={14} className="shrink-0" />
                    <span className="truncate flex-1">{tab.name}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onTogglePinTab(tab.id)}
                    title={isPinned ? 'Unpin' : 'Pin'}
                    className={cn(
                      'absolute right-1.5 p-1 rounded',
                      isPinned ? 'text-amber-500' : 'text-slate-400 opacity-0 group-hover/fly:opacity-100 hover:text-amber-500'
                    )}
                  >
                    <Star size={11} className={isPinned ? 'fill-amber-500' : ''} />
                  </button>
                </div>
              );
            })}
        </div>
      )}

      {/* Rail Bottom Actions */}
      <div className="p-2 border-t border-slate-200/90 dark:border-slate-800/90 flex flex-col items-center gap-1.5">
        <button
          type="button"
          onClick={() => onChangeNavLayout('topbar')}
          title="Switch to Top Ribbon navigation"
          aria-label="Switch to Top Ribbon navigation"
          className="w-10 h-9 rounded-lg flex items-center justify-center text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
        >
          <PanelTop size={16} />
        </button>
        <button
          type="button"
          onClick={() => onOpenCustomizer('menu')}
          title="Customize Menu & Layout"
          aria-label="Customize Menu & Layout"
          className="w-10 h-9 rounded-lg flex items-center justify-center text-slate-400 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
        >
          <Sliders size={16} />
        </button>
      </div>
    </aside>
  );

  return (
    <>
      {/* Desktop Sidebar or Icon Rail */}
      {navLayout === 'sidebar' && (
        <aside
          style={{ width: `${sidebarWidth}px` }}
          className="hidden lg:flex flex-col shrink-0 relative border-r border-slate-200/90 dark:border-slate-800/90 z-20"
        >
          {renderExpandedSidebarContent(false)}
          {/* Draggable Right-Edge Resize Handle */}
          <div
            role="separator"
            aria-orientation="vertical"
            aria-label="Resize navigation sidebar"
            title="Drag to resize sidebar width"
            onMouseDown={() => setIsResizing(true)}
            className={cn(
              'absolute top-0 right-0 bottom-0 w-1.5 cursor-col-resize transition-colors z-30',
              isResizing
                ? 'bg-emerald-500/70'
                : 'hover:bg-emerald-500/40 bg-transparent'
            )}
          />
        </aside>
      )}

      {navLayout === 'rail' && renderIconRail()}

      {/* Mobile / Narrow Viewport Slide-Over Navigation Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-950/60 backdrop-blur-xs"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <div className="relative w-72 max-w-[85vw] h-full shadow-2xl z-10 border-r border-slate-200 dark:border-slate-800">
            {renderExpandedSidebarContent(true)}
          </div>
        </div>
      )}
    </>
  );
}

/* ============================================================================
 * TOP RIBBON NAVIGATION BAR (Used when navLayout === 'topbar')
 * Gives 100% horizontal viewport width with Pinned shortcuts + Category dropdowns
 * ========================================================================== */

interface TopNavRibbonProps {
  tabs: NavTabDefinition[];
  orderedCategories: string[];
  activeTab: string;
  pinnedTabIds: string[];
  secmonState: SecMonBadgeState;
  onSelectTab: (tabId: string) => void;
  onNavigateSecmonSection: (section: 'asset_monitor' | 'ports' | 'alerts') => void;
  onTogglePinTab: (tabId: string) => void;
  onOpenCustomizer: (section?: 'layout' | 'menu' | 'widgets') => void;
}

export function TopNavRibbon({
  tabs,
  orderedCategories,
  activeTab,
  pinnedTabIds,
  secmonState,
  onSelectTab,
  onNavigateSecmonSection,
  onTogglePinTab,
  onOpenCustomizer,
}: TopNavRibbonProps) {
  const [openCategory, setOpenCategory] = useState<string | null>(null);
  const ribbonRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!openCategory) return;
    const onDown = (e: MouseEvent) => {
      if (ribbonRef.current && !ribbonRef.current.contains(e.target as Node)) {
        setOpenCategory(null);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpenCategory(null);
    };
    document.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [openCategory]);

  const categoriesWithTabs = useMemo(
    () =>
      orderedCategories
        .map((cat) => ({ cat, items: tabs.filter((t) => t.category === cat) }))
        .filter((g) => g.items.length > 0),
    [orderedCategories, tabs]
  );

  return (
    <div
      ref={ribbonRef}
      className="hidden lg:flex items-center justify-between gap-4 px-6 h-11 bg-slate-50/90 dark:bg-[#0c1016] border-b border-slate-200/90 dark:border-slate-800/90 relative z-20 shrink-0"
    >
      <div className="flex items-center gap-1 min-w-0 overflow-x-auto custom-scrollbar">
        {categoriesWithTabs.map(({ cat, items }) => {
          const isGroupActive = items.some((t) => t.id === activeTab);
          const isOpen = openCategory === cat;
          const shortLabel =
            cat === 'Security Monitoring Service'
              ? 'Security Monitoring'
              : cat === 'Vulnerability & Auditing'
              ? 'Vuln & Audit'
              : cat === 'Intelligence & Recon'
              ? 'Intel & Recon'
              : cat === 'Network Diagnostics'
              ? 'Network Tools'
              : cat === 'Utilities & System'
              ? 'Utilities'
              : cat;

          return (
            <div key={cat} className="relative shrink-0">
              <button
                type="button"
                onClick={() => {
                  if (items.length === 1 && cat !== 'Security Monitoring Service') {
                    onSelectTab(items[0].id);
                    setOpenCategory(null);
                  } else {
                    setOpenCategory(isOpen ? null : cat);
                  }
                }}
                className={cn(
                  'px-3 py-1.5 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0',
                  isGroupActive || isOpen
                    ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-400 font-semibold'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-950 dark:hover:text-slate-100 hover:bg-slate-200/60 dark:hover:bg-slate-800/70'
                )}
              >
                <span>{shortLabel}</span>
                {cat === 'Security Monitoring Service' && secmonState.totalUnacknowledgedThreats > 0 && (
                  <span className="px-1 py-0.2 rounded bg-red-500/15 text-red-600 dark:text-red-400 font-mono text-[10px] font-bold tabular-nums">
                    {secmonState.totalUnacknowledgedThreats}
                  </span>
                )}
                {(items.length > 1 || cat === 'Security Monitoring Service') && (
                  <ChevronDown size={12} className={cn('transition-transform', isOpen && 'rotate-180')} />
                )}
              </button>
            </div>
          );
        })}
      </div>

      {/* Dropdown Mega-Popover */}
      {openCategory && (
        <div className="absolute left-6 top-11 mt-1 z-50 bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl shadow-2xl p-3 min-w-[280px] max-w-xl">
          <div className="flex items-center justify-between pb-2 mb-2 border-b border-slate-100 dark:border-slate-800">
            <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              {openCategory}
            </span>
            <button
              type="button"
              onClick={() => setOpenCategory(null)}
              className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
            >
              <X size={13} />
            </button>
          </div>

          {openCategory === 'Security Monitoring Service' ? (
            <div className="grid grid-cols-1 gap-1">
              {(
                [
                  { id: 'asset_monitor' as const, label: 'Target & Port Monitor', icon: Crosshair },
                  { id: 'ports' as const, label: 'Port Matrix & Scope', icon: Server },
                  { id: 'alerts' as const, label: 'Live Threat Alerts', icon: ShieldAlert },
                ] as const
              ).map(({ id, label, icon: Icon }) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => {
                    onNavigateSecmonSection(id);
                    setOpenCategory(null);
                  }}
                  className="flex items-center gap-2.5 px-3 py-2 rounded-lg text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-emerald-500/10 hover:text-emerald-700 dark:hover:text-emerald-400 transition-colors text-left"
                >
                  <Icon size={14} />
                  <span>{label}</span>
                </button>
              ))}
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-1">
              {tabs
                .filter((t) => t.category === openCategory)
                .map((tab) => {
                  const Icon = tab.icon;
                  const isActive = activeTab === tab.id;
                  const isPinned = pinnedTabIds.includes(tab.id);
                  return (
                    <div key={tab.id} className="group/dd relative flex items-center">
                      <button
                        type="button"
                        data-testid={`sidebar-tab-${tab.id}`}
                        onClick={() => {
                          onSelectTab(tab.id);
                          setOpenCategory(null);
                        }}
                        className={cn(
                          'w-full flex items-center gap-2.5 pl-2.5 pr-7 py-2 rounded-lg text-xs transition-colors text-left',
                          isActive
                            ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-400 font-semibold'
                            : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/80 font-medium'
                        )}
                      >
                        <Icon size={14} className="shrink-0 opacity-80" />
                        <span className="truncate">{tab.name}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => onTogglePinTab(tab.id)}
                        className={cn(
                          'absolute right-1.5 p-1 rounded',
                          isPinned
                            ? 'text-amber-500'
                            : 'text-slate-400 opacity-0 group-hover/dd:opacity-100 hover:text-amber-500'
                        )}
                      >
                        <Star size={11} className={isPinned ? 'fill-amber-500' : ''} />
                      </button>
                    </div>
                  );
                })}
            </div>
          )}
        </div>
      )}

      <button
        type="button"
        onClick={() => onOpenCustomizer('menu')}
        className="text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-emerald-600 dark:hover:text-emerald-400 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
      >
        <Sliders size={13} />
        <span>Edit Menu</span>
      </button>
    </div>
  );
}

/* ============================================================================
 * WORKSPACE TOP HEADER BAR (Clean 3-Zone Enterprise SaaS Bar)
 * ========================================================================== */

export interface WorkspaceTopBarProps {
  navLayout: NavLayoutMode;
  canvasWidth: CanvasWidthMode;
  dashboardGrid: DashboardGridMode;
  isDark: boolean;
  activeTabMeta: NavTabDefinition | undefined;
  filteredTabs: NavTabDefinition[];
  quickInspectInput: string;
  onQuickInspectInputChange: (value: string) => void;
  onSubmitQuickInspect: () => void;
  socAuthInitialized: boolean;
  socProtectionEnabled: boolean;
  socUser: { username: string; role: string } | null;
  onOpenSocAuthOrCases: () => void;
  onOpenMobileMenu: () => void;
  onSelectSearchTab: (tabId: string, target?: string) => void;
  onChangeNavLayout: (mode: NavLayoutMode) => void;
  onChangeCanvasWidth: (mode: CanvasWidthMode) => void;
  onChangeDashboardGrid: (mode: DashboardGridMode) => void;
  onToggleTheme: () => void;
  onOpenCustomizer: (section?: 'layout' | 'menu' | 'widgets') => void;
  onGoHome: () => void;
}

export function WorkspaceTopBar({
  navLayout,
  canvasWidth,
  dashboardGrid,
  isDark,
  activeTabMeta,
  filteredTabs,
  quickInspectInput,
  onQuickInspectInputChange,
  onSubmitQuickInspect,
  socAuthInitialized,
  socProtectionEnabled,
  socUser,
  onOpenSocAuthOrCases,
  onOpenMobileMenu,
  onSelectSearchTab,
  onChangeNavLayout,
  onChangeCanvasWidth,
  onChangeDashboardGrid,
  onToggleTheme,
  onOpenCustomizer,
  onGoHome,
}: WorkspaceTopBarProps) {
  const [layoutMenuOpen, setLayoutMenuOpen] = useState(false);
  const layoutMenuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!layoutMenuOpen) return;
    const onDown = (e: MouseEvent) => {
      if (layoutMenuRef.current && !layoutMenuRef.current.contains(e.target as Node)) {
        setLayoutMenuOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setLayoutMenuOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [layoutMenuOpen]);

  return (
    <header className="h-16 border-b border-slate-200/90 dark:border-slate-800/90 bg-white/95 dark:bg-[#0e1218]/95 backdrop-blur-sm flex items-center justify-between px-4 sm:px-6 lg:px-8 gap-4 shrink-0 z-20">
      {/* Left Zone: Mobile Menu Trigger + Brand (in topbar mode) + Breadcrumb Trail */}
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          className="lg:hidden p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0"
          aria-label="Open navigation menu"
        >
          <Menu size={18} />
        </button>

        {navLayout === 'topbar' && (
          <button
            type="button"
            onClick={onGoHome}
            className="hidden lg:flex items-center gap-2.5 pr-3 mr-1 border-r border-slate-200 dark:border-slate-800 shrink-0"
          >
            <div className="w-7 h-7 rounded-lg bg-emerald-600 dark:bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-white dark:text-emerald-400">
              <Shield size={16} />
            </div>
            <span className="font-semibold text-sm tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
              NetSec Tool
            </span>
          </button>
        )}

        <div className="flex items-center gap-2 min-w-0 text-sm">
          {activeTabMeta?.category && (
            <>
              <span className="hidden md:inline text-slate-400 dark:text-slate-500 truncate max-w-[180px] whitespace-nowrap">
                {activeTabMeta.category}
              </span>
              <span className="hidden md:inline text-slate-300 dark:text-slate-700" aria-hidden="true">
                /
              </span>
            </>
          )}
          <h2 className="font-semibold text-[15px] text-slate-900 dark:text-slate-100 truncate whitespace-nowrap">
            {activeTabMeta?.name || 'Dashboard Overview'}
          </h2>
        </div>
      </div>

      {/* Center Zone: Global Smart Search (⌘K) */}
      <div className="flex-1 flex justify-center max-w-lg min-w-0">
        <GlobalHeaderSearch tabs={filteredTabs} onSelectTab={onSelectSearchTab} />
      </div>

      {/* Right Zone: Quick IP Inspect + Workspace Layout Control + SOC Auth */}
      <div className="flex items-center gap-2 shrink-0">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            onSubmitQuickInspect();
          }}
          className="hidden 2xl:flex items-center gap-1.5 bg-slate-100 dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-lg px-2.5 py-1.5 focus-within:border-emerald-500/60 transition-colors"
        >
          <Crosshair size={13} className="text-emerald-600 dark:text-emerald-400 shrink-0" />
          <input
            type="text"
            value={quickInspectInput}
            onChange={(e) => onQuickInspectInputChange(e.target.value)}
            placeholder="Inspect IP..."
            aria-label="Quick inspect IP address"
            className="w-28 bg-transparent text-xs font-mono text-slate-800 dark:text-slate-200 placeholder:text-slate-400 focus:outline-none"
          />
          <button
            type="submit"
            className="px-2 py-0.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white text-[11px] font-semibold transition-colors whitespace-nowrap"
          >
            Go
          </button>
        </form>

        {/* Workspace Layout & Appearance Quick Popover */}
        <div ref={layoutMenuRef} className="relative">
          <button
            type="button"
            data-testid="workspace-layout-trigger"
            onClick={() => setLayoutMenuOpen((prev) => !prev)}
            className={cn(
              'px-2.5 py-2 rounded-lg border text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
              layoutMenuOpen
                ? 'bg-emerald-500/12 border-emerald-500/40 text-emerald-700 dark:text-emerald-300'
                : 'bg-slate-100/80 dark:bg-slate-900 border-slate-200/90 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800'
            )}
            title="Workspace layout, menu mode & display settings"
          >
            <LayoutGrid size={14} />
            <span className="hidden sm:inline">Workspace</span>
          </button>

          {layoutMenuOpen && (
            <div
              data-testid="workspace-layout-popover"
              className="absolute right-0 top-11 z-50 w-72 bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl shadow-2xl p-3.5 space-y-3.5 text-xs"
            >
              <div className="flex items-center justify-between pb-2 border-b border-slate-100 dark:border-slate-800">
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  Workspace Display
                </span>
                <button
                  type="button"
                  onClick={onToggleTheme}
                  className="inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-200 dark:hover:bg-slate-700 transition-colors"
                >
                  {isDark ? <Sun size={13} /> : <Moon size={13} />}
                  <span>{isDark ? 'Light' : 'Dark'}</span>
                </button>
              </div>

              {/* Navigation Mode */}
              <div className="space-y-1.5">
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  Navigation Menu Style
                </div>
                <div className="grid grid-cols-3 gap-1 p-1 bg-slate-100 dark:bg-slate-900 rounded-lg">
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
                      className={cn(
                        'py-1.5 px-2 rounded-md text-[11px] font-medium flex flex-col items-center gap-1 transition-colors',
                        navLayout === id
                          ? 'bg-white dark:bg-slate-800 text-emerald-700 dark:text-emerald-400 shadow-xs'
                          : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                      )}
                    >
                      <Icon size={14} />
                      <span>{label}</span>
                    </button>
                  ))}
                </div>
              </div>

              {/* Canvas Width */}
              <div className="space-y-1.5">
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  Content Canvas Width
                </div>
                <div className="grid grid-cols-3 gap-1 p-1 bg-slate-100 dark:bg-slate-900 rounded-lg">
                  {(
                    [
                      { id: 'focused' as const, label: 'Focused' },
                      { id: 'wide' as const, label: 'Wide' },
                      { id: 'full' as const, label: 'Full Bleed' },
                    ] as const
                  ).map(({ id, label }) => (
                    <button
                      key={id}
                      type="button"
                      onClick={() => onChangeCanvasWidth(id)}
                      className={cn(
                        'py-1.5 px-2 rounded-md text-[11px] font-medium transition-colors whitespace-nowrap',
                        canvasWidth === id
                          ? 'bg-white dark:bg-slate-800 text-emerald-700 dark:text-emerald-400 shadow-xs'
                          : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                      )}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              {/* Dashboard Grid Mode */}
              <div className="space-y-1.5">
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  Dashboard Grid
                </div>
                <div className="grid grid-cols-2 gap-1 p-1 bg-slate-100 dark:bg-slate-900 rounded-lg">
                  <button
                    type="button"
                    onClick={() => onChangeDashboardGrid('expansive')}
                    className={cn(
                      'py-1.5 px-2 rounded-md text-[11px] font-medium flex items-center justify-center gap-1.5 transition-colors',
                      dashboardGrid === 'expansive'
                        ? 'bg-white dark:bg-slate-800 text-emerald-700 dark:text-emerald-400 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    )}
                  >
                    <Maximize2 size={12} />
                    <span>2-Col Grid</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onChangeDashboardGrid('single')}
                    className={cn(
                      'py-1.5 px-2 rounded-md text-[11px] font-medium flex items-center justify-center gap-1.5 transition-colors',
                      dashboardGrid === 'single'
                        ? 'bg-white dark:bg-slate-800 text-emerald-700 dark:text-emerald-400 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    )}
                  >
                    <Minimize2 size={12} />
                    <span>Single Stack</span>
                  </button>
                </div>
              </div>

              <button
                type="button"
                onClick={() => {
                  setLayoutMenuOpen(false);
                  onOpenCustomizer('layout');
                }}
                className="w-full py-2 px-3 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold flex items-center justify-center gap-1.5 transition-colors"
              >
                <Sliders size={13} />
                <span>Open Menu &amp; Workspace Studio</span>
              </button>
            </div>
          )}
        </div>

        {/* SOC Operator Access Button */}
        <button
          type="button"
          onClick={onOpenSocAuthOrCases}
          className={cn(
            'px-3 py-2 rounded-lg border text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0',
            socUser
              ? 'bg-emerald-500/12 border-emerald-500/35 text-emerald-700 dark:text-emerald-300'
              : !socAuthInitialized
              ? 'bg-amber-500/12 border-amber-500/35 text-amber-700 dark:text-amber-300'
              : 'bg-slate-100/80 dark:bg-slate-900 border-slate-200/90 dark:border-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-200/70 dark:hover:bg-slate-800'
          )}
          title="SOC Operator Authentication & Access Control"
        >
          {socProtectionEnabled ? <Lock size={13} /> : <Unlock size={13} />}
          <span>
            {socUser
              ? `${socUser.username} (${socUser.role})`
              : !socAuthInitialized
              ? 'Claim Admin'
              : 'SOC Sign In'}
          </span>
        </button>

        {/* Direct Theme Toggle */}
        <button
          type="button"
          onClick={onToggleTheme}
          className="p-2 text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg transition-colors shrink-0"
          title={isDark ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
          aria-label={isDark ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
        >
          {isDark ? <Sun size={18} /> : <Moon size={18} />}
        </button>
      </div>
    </header>
  );
}
