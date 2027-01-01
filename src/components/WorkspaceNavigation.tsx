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
  Sun,
  Moon,
  Lock,
  Unlock,
  Menu,
  Folder,
  ChevronsUpDown,
  Building2,
  Clock,
  Bell,
  Palette,
  Command,
  Check,
  Radar,
} from 'lucide-react';
import { clsx } from 'clsx';
import { twMerge } from 'tailwind-merge';
import GlobalHeaderSearch from './GlobalHeaderSearch';
import { useTenant } from '../context/TenantContext';
import type {
  NavLayoutMode,
  CanvasWidthMode,
  DashboardGridMode,
  UiDensityMode,
  CorporateProfile,
} from '../hooks/useWorkspaceNavigation';

function cn(...inputs: (string | undefined | null | false)[]) {
  return twMerge(clsx(inputs));
}

export type CustomizerSection = 'appearance' | 'layout' | 'menu' | 'widgets' | 'corporate';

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

/* ============================================================================
 * OPTIONAL CORPORATE GOVERNANCE BAR (Hidden by default in Minimalist Mode)
 * ========================================================================== */

interface CorporateGovernanceBarProps {
  profile: CorporateProfile;
  socUser: { username: string; role: string } | null;
  onEditProfile: () => void;
}

export function CorporateGovernanceBar({
  profile,
  socUser,
  onEditProfile,
}: CorporateGovernanceBarProps) {
  const [now, setNow] = useState(() => new Date());

  useEffect(() => {
    const timer = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  if (!profile.showClassificationBar) return null;

  const formattedClock = profile.utcClock
    ? `${now.toISOString().slice(0, 10)} ${now.toISOString().slice(11, 19)} UTC`
    : `${now.toLocaleDateString()} ${now.toLocaleTimeString([], { hour12: false })}`;

  const classificationColor =
    profile.classification === 'Restricted'
      ? 'text-red-600 dark:text-red-400'
      : profile.classification === 'Confidential'
      ? 'text-amber-700 dark:text-amber-400'
      : profile.classification === 'Internal'
      ? 'ui-accent-text'
      : 'text-slate-600 dark:text-slate-400';

  return (
    <div
      data-testid="corporate-governance-bar"
      className="h-7 px-4 sm:px-6 bg-slate-100/80 dark:bg-[#070a0f] border-b border-slate-200/80 dark:border-slate-800/80 flex items-center justify-between gap-4 text-[11px] text-slate-600 dark:text-slate-400 shrink-0 select-none"
    >
      <div className="flex items-center gap-2 min-w-0">
        <span className={cn('font-semibold shrink-0', classificationColor)}>
          {profile.classification}
        </span>
        <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
        <span className="font-medium text-slate-800 dark:text-slate-200 truncate">
          {profile.organizationName}
        </span>
        <span className="hidden md:inline text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
        <span className="hidden md:inline text-slate-500 dark:text-slate-400 truncate">
          {profile.environment}
        </span>
      </div>

      <div className="flex items-center gap-3 shrink-0">
        {socUser && (
          <span className="hidden lg:inline text-slate-500 dark:text-slate-400 whitespace-nowrap">
            {socUser.username} · {socUser.role}
          </span>
        )}
        <span className="inline-flex items-center gap-1.5 font-mono tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap">
          <Clock size={11} className="text-slate-400" />
          {formattedClock}
        </span>
        <button
          type="button"
          onClick={onEditProfile}
          className="hidden sm:inline-flex items-center gap-1 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap"
          title="Configure organization profile"
        >
          <Building2 size={11} />
          <span>Profile</span>
        </button>
      </div>
    </div>
  );
}

/* ============================================================================
 * MINIMALIST ADAPTIVE SIDEBAR & COMPACT ICON RAIL
 * ========================================================================== */

export interface WorkspaceSidebarProps {
  navLayout: NavLayoutMode;
  uiDensity: UiDensityMode;
  corporateProfile: CorporateProfile;
  sidebarWidth: number;
  minimalMode?: boolean;
  onResizeSidebar: (width: number) => void;
  onChangeNavLayout: (mode: NavLayoutMode) => void;
  tabs: NavTabDefinition[];
  orderedCategories: string[];
  customCategories: string[];
  activeTab: string;
  secmonActiveSection: 'asset_monitor' | 'ping_monitor' | 'threat_timeline' | 'ports' | 'alerts';
  pinnedTabIds: string[];
  collapsedCategories: string[];
  secmonState: SecMonBadgeState;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  onSelectTab: (tabId: string) => void;
  onNavigateSecmonSection: (section: 'asset_monitor' | 'ping_monitor' | 'threat_timeline' | 'ports' | 'alerts') => void;
  onTogglePinTab: (tabId: string) => void;
  onToggleCategoryCollapse: (category: string) => void;
  onExpandAllCategories: () => void;
  onCollapseAllCategories: () => void;
  onReorderCategories: (dragged: string, target: string) => void;
  onReorderTab: (draggedTabId: string, targetTabId: string) => void;
  onMoveTabToCategory: (tabId: string, category: string, defaultCategory: string) => void;
  onOpenCustomizer: (initialSection?: CustomizerSection) => void;
}

export function WorkspaceSidebar({
  navLayout,
  uiDensity,
  corporateProfile,
  sidebarWidth,
  minimalMode = true,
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

  const navItemPad =
    uiDensity === 'compact'
      ? 'py-1.5 text-xs'
      : uiDensity === 'airy'
      ? 'py-2 text-[13.5px]'
      : 'py-1.5 text-[13px]';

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

  useEffect(() => {
    if (!isResizing) return;
    const handleMouseMove = (e: MouseEvent) => onResizeSidebar(e.clientX);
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

  const renderCountText = (tabId: string) => {
    if (tabId === 'dashboard' && secmonState.newEventsSinceLastAccessCount > 0) {
      return (
        <span
          data-testid="dashboard-new-events-badge"
          aria-label={`${secmonState.newEventsSinceLastAccessCount} new security events`}
          className={cn(
            'ml-auto text-[11px] font-mono font-semibold tabular-nums shrink-0',
            secmonState.highestNewEventSeverity === 'Critical'
              ? 'text-red-600 dark:text-red-400'
              : secmonState.highestNewEventSeverity === 'High'
              ? 'text-amber-600 dark:text-amber-400'
              : 'ui-accent-text'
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
            'ml-auto text-[11px] font-mono font-semibold tabular-nums shrink-0',
            secmonState.highestUnackSeverity === 'Critical'
              ? 'text-red-600 dark:text-red-400'
              : 'text-amber-600 dark:text-amber-400'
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

  const renderExpandedSidebarContent = (isMobileDrawer = false) => (
    <div
      className="flex flex-col h-full text-slate-900 dark:text-slate-100 select-none"
      style={{ backgroundColor: 'var(--ui-surface)' }}
    >
      {/* Minimal Brand Header */}
      <div className="h-14 px-4 flex items-center justify-between border-b border-slate-200/70 dark:border-slate-800/80 shrink-0">
        <button
          type="button"
          onClick={() => {
            onSelectTab('dashboard');
            if (isMobileDrawer) onCloseMobile();
          }}
          className="flex items-center gap-2.5 text-left min-w-0"
        >
          <div className="w-7 h-7 ui-radius-sm ui-accent-solid flex items-center justify-center shrink-0">
            <Shield size={15} />
          </div>
          <span className="font-semibold text-sm tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap truncate">
            NetSec
          </span>
        </button>

        <div className="flex items-center gap-1 shrink-0">
          {!isMobileDrawer ? (
            <button
              type="button"
              onClick={() => onChangeNavLayout('rail')}
              className="p-1.5 ui-radius-sm text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800/70 transition-colors"
              title="Collapse to icon rail"
              aria-label="Collapse sidebar to icon rail"
            >
              <PanelLeftClose size={15} />
            </button>
          ) : (
            <button
              type="button"
              onClick={onCloseMobile}
              className="p-1.5 ui-radius-sm text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800/70 transition-colors"
              aria-label="Close navigation menu"
            >
              <X size={16} />
            </button>
          )}
        </div>
      </div>

      {/* Quiet Quick Filter */}
      <div className="px-3 pt-3 pb-2 shrink-0">
        <div className="relative flex items-center">
          <Search size={13} className="absolute left-2.5 text-slate-400 pointer-events-none" />
          <input
            type="text"
            value={menuFilter}
            onChange={(e) => setMenuFilter(e.target.value)}
            placeholder="Find module..."
            aria-label="Filter navigation modules"
            className="w-full pl-8 pr-7 py-1.5 bg-slate-50/80 dark:bg-slate-900/50 border border-slate-200/80 dark:border-slate-800 ui-radius-sm text-xs text-slate-800 dark:text-slate-200 placeholder:text-slate-400 focus:outline-none focus:border-slate-400 dark:focus:border-slate-600 transition-colors"
          />
          {menuFilter ? (
            <button
              type="button"
              onClick={() => setMenuFilter('')}
              aria-label="Clear menu filter"
              className="absolute right-2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
            >
              <X size={13} />
            </button>
          ) : (
            <button
              type="button"
              onClick={allCollapsed ? onExpandAllCategories : onCollapseAllCategories}
              className="absolute right-2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-colors"
              title={allCollapsed ? 'Expand all menu groups' : 'Collapse all menu groups'}
              aria-label={allCollapsed ? 'Expand all groups' : 'Collapse all groups'}
            >
              <ChevronsUpDown size={13} />
            </button>
          )}
        </div>
      </div>

      {/* Clean Scrollable Navigation Tree */}
      <nav
        className={cn(
          'flex-1 px-3 pb-4 overflow-y-auto custom-scrollbar',
          uiDensity === 'compact' ? 'space-y-2.5' : 'space-y-4'
        )}
        aria-label="Primary navigation"
      >
        {/* Pinned Favorites */}
        {!filterLower && pinnedTabs.length > 0 && (
          <div className="space-y-0.5 pt-1">
            <div className="px-2 pb-1 flex items-center justify-between text-[11px] font-medium text-slate-400 dark:text-slate-500">
              <span>Pinned</span>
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
                      'w-full flex items-center gap-2.5 pl-2.5 pr-7 ui-radius-sm transition-colors duration-150 text-left',
                      navItemPad,
                      isActive
                        ? 'ui-accent-soft font-semibold'
                        : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100/80 dark:hover:bg-slate-800/60 hover:text-slate-950 dark:hover:text-white font-medium'
                    )}
                  >
                    <Icon size={15} className="shrink-0 opacity-80" />
                    <span className="truncate flex-1 whitespace-nowrap">{tab.name}</span>
                    {renderCountText(tab.id)}
                  </button>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onTogglePinTab(tab.id);
                    }}
                    title="Unpin"
                    aria-label={`Unpin ${tab.name}`}
                    className="absolute right-1.5 p-1 rounded text-amber-500 opacity-0 group-hover/item:opacity-100 hover:bg-slate-200/70 dark:hover:bg-slate-700/70 transition-opacity"
                  >
                    <Star size={11} className="fill-amber-500" />
                  </button>
                </div>
              );
            })}
            <div className="pt-2.5 border-b border-slate-200/70 dark:border-slate-800/70" />
          </div>
        )}

        {/* Accordion / Ordered Categories */}
        <div className={uiDensity === 'compact' ? 'space-y-1.5' : 'space-y-2'}>
          {orderedCategories.map((cat) => {
            const categoryTabs = visibleTabs.filter((t) => t.category === cat);
            const isCustomGroup = customCategories.includes(cat);
            const isCollapsed = !filterLower && collapsedCategories.includes(cat);

            if (cat === 'Security Monitoring Service' && categoryTabs.some((t) => t.id === 'secmon')) {
              const secmonItems: Array<{
                id: 'asset_monitor' | 'ping_monitor' | 'threat_timeline' | 'ports' | 'alerts';
                label: string;
                icon: React.ComponentType<{ size?: number; className?: string }>;
                testId?: string;
                showThreatCount?: boolean;
              }> = [
                { id: 'asset_monitor', label: 'Target & Port Monitor', icon: Crosshair, testId: 'sidebar-tab-secmon' },
                { id: 'ping_monitor', label: 'Ping & Reachability', icon: Activity, testId: 'sidebar-secmon-ping' },
                { id: 'threat_timeline', label: 'Forensic Event Timeline', icon: Clock, testId: 'sidebar-secmon-timeline' },
                { id: 'ports', label: 'Port Matrix & Scope', icon: Server, testId: 'sidebar-secmon-ports' },
                { id: 'alerts', label: 'Live Threat Alerts', icon: ShieldAlert, testId: 'sidebar-secmon-alerts', showThreatCount: true },
              ];
              const siblingSecmonTabs = categoryTabs.filter((t) => t.id !== 'secmon');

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
                    if ((draggedCategory && draggedCategory !== cat) || draggedTabId) {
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
                  onDragEnd={() => {
                    setDraggedCategory(null);
                    setDragOverCategory(null);
                  }}
                  className={cn(
                    'space-y-0.5 ui-radius-sm transition-colors',
                    dragOverCategory === cat && 'ui-accent-soft p-1'
                  )}
                >
                  <button
                    type="button"
                    onClick={() => onToggleCategoryCollapse(cat)}
                    className="w-full px-2 py-1.5 flex items-center justify-between gap-2 text-left group/cat hover:text-slate-900 dark:hover:text-slate-100 transition-colors"
                  >
                    <span className="flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 group-hover/cat:text-slate-900 dark:group-hover/cat:text-slate-100 truncate">
                      {isCollapsed ? (
                        <ChevronRight size={12} className="shrink-0 opacity-65" />
                      ) : (
                        <ChevronDown size={12} className="shrink-0 opacity-65" />
                      )}
                      <span className="truncate">Security Monitoring</span>
                    </span>
                    <span
                      className={cn(
                        'text-[10px] font-mono tabular-nums shrink-0',
                        secmonState.isMonitoring && secmonState.isSseConnected
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : 'text-slate-400 dark:text-slate-500'
                      )}
                    >
                      {secmonState.isMonitoring && secmonState.isSseConnected ? 'Live' : 'Idle'}
                    </span>
                  </button>

                  {!isCollapsed && (
                    <div className="space-y-0.5 pl-1">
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
                              'w-full flex items-center gap-2.5 px-2.5 ui-radius-sm transition-colors duration-150 text-left',
                              navItemPad,
                              isCurrent
                                ? 'ui-accent-soft font-semibold'
                                : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100/80 dark:hover:bg-slate-800/60 hover:text-slate-950 dark:hover:text-slate-100 font-medium'
                            )}
                          >
                            <ItemIcon size={14} className="shrink-0 opacity-80" />
                            <span className="truncate flex-1 whitespace-nowrap">{item.label}</span>
                            {item.showThreatCount && secmonState.totalUnacknowledgedThreats > 0 && (
                              <span
                                data-testid="secmon-tab-badge"
                                className={cn(
                                  'ml-auto text-[11px] font-mono font-semibold tabular-nums shrink-0',
                                  secmonState.highestUnackSeverity === 'Critical'
                                    ? 'text-red-600 dark:text-red-400'
                                    : 'text-amber-600 dark:text-amber-400'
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

                      {siblingSecmonTabs.length > 0 && (
                        <div className="pt-1.5 mt-1.5 border-t border-slate-200/60 dark:border-slate-800/70 space-y-0.5">
                          {siblingSecmonTabs.map((tab) => {
                            const Icon = tab.icon;
                            const isActive = activeTab === tab.id;
                            const isPinned = pinnedTabIds.includes(tab.id);
                            return (
                              <div key={tab.id} className="group/item relative flex items-center ui-radius-sm">
                                <button
                                  type="button"
                                  data-testid={`sidebar-tab-${tab.id}`}
                                  onClick={() => {
                                    onSelectTab(tab.id);
                                    if (isMobileDrawer) onCloseMobile();
                                  }}
                                  className={cn(
                                    'w-full flex items-center gap-2.5 pl-2.5 pr-7 ui-radius-sm transition-colors duration-150 text-left',
                                    navItemPad,
                                    isActive
                                      ? 'ui-accent-soft font-semibold'
                                      : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100/80 dark:hover:bg-slate-800/60 hover:text-slate-950 dark:hover:text-slate-100 font-medium'
                                  )}
                                >
                                  <Icon size={14} className="shrink-0 opacity-80" />
                                  <span className="truncate flex-1 whitespace-nowrap">{tab.name}</span>
                                </button>
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    onTogglePinTab(tab.id);
                                  }}
                                  title={isPinned ? 'Unpin' : 'Pin'}
                                  aria-label={isPinned ? `Unpin ${tab.name}` : `Pin ${tab.name}`}
                                  className={cn(
                                    'absolute right-1.5 p-1 rounded transition-opacity hover:bg-slate-200/70 dark:hover:bg-slate-700/70',
                                    isPinned
                                      ? 'text-amber-500 opacity-85'
                                      : 'text-slate-400 opacity-0 group-hover/item:opacity-100 hover:text-amber-500'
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
                </div>
              );
            }

            if (categoryTabs.length === 0 && !isCustomGroup) return null;
            if (categoryTabs.length === 0 && filterLower) return null;

            return (
              <div
                key={cat}
                onDragOver={(e) => {
                  if ((draggedCategory && draggedCategory !== cat) || draggedTabId) {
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
                  'space-y-0.5 ui-radius-sm transition-colors',
                  dragOverCategory === cat && 'ui-accent-soft p-1'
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
                  className="w-full px-2 py-1.5 flex items-center justify-between gap-2 text-left group/cat hover:text-slate-900 dark:hover:text-slate-100 transition-colors"
                  title="Click to toggle · Drag to reorder group"
                >
                  <span className="flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 group-hover/cat:text-slate-900 dark:group-hover/cat:text-slate-100 truncate">
                    {isCollapsed ? (
                      <ChevronRight size={12} className="shrink-0 opacity-65" />
                    ) : (
                      <ChevronDown size={12} className="shrink-0 opacity-65" />
                    )}
                    {isCustomGroup && <Folder size={11} className="ui-accent-text shrink-0" />}
                    <span className="truncate">{cat}</span>
                  </span>
                  {!minimalMode && (
                    <span className="text-[10px] font-mono tabular-nums text-slate-400 shrink-0">
                      {categoryTabs.length}
                    </span>
                  )}
                </button>

                {!isCollapsed && (
                  <div className="space-y-0.5 pl-1">
                    {categoryTabs.length === 0 ? (
                      <div className="px-3 py-2 text-[11px] text-slate-400">
                        Drag a module here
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
                              'group/item relative flex items-center ui-radius-sm',
                              isDropOver && 'ring-1 ring-slate-400/60'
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
                                'w-full flex items-center gap-2.5 pl-2.5 pr-7 ui-radius-sm transition-colors duration-150 text-left',
                                navItemPad,
                                isActive
                                  ? 'ui-accent-soft font-semibold'
                                  : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100/80 dark:hover:bg-slate-800/60 hover:text-slate-950 dark:hover:text-slate-100 font-medium'
                              )}
                            >
                              <Icon size={14} className="shrink-0 opacity-80" />
                              <span className="truncate flex-1 whitespace-nowrap">{tab.name}</span>
                              {renderCountText(tab.id)}
                            </button>

                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onTogglePinTab(tab.id);
                              }}
                              title={isPinned ? 'Unpin' : 'Pin'}
                              aria-label={isPinned ? `Unpin ${tab.name}` : `Pin ${tab.name}`}
                              className={cn(
                                'absolute right-1.5 p-1 rounded transition-opacity hover:bg-slate-200/70 dark:hover:bg-slate-700/70',
                                isPinned
                                  ? 'text-amber-500 opacity-85'
                                  : 'text-slate-400 opacity-0 group-hover/item:opacity-100 hover:text-amber-500'
                              )}
                            >
                              <Star size={11} className={isPinned ? 'fill-amber-500' : ''} />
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
        </div>

        {visibleTabs.length === 0 && (
          <div className="px-3 py-6 text-center text-xs text-slate-400 space-y-2">
            <p>No modules match &ldquo;{menuFilter}&rdquo;.</p>
            <button
              type="button"
              onClick={() => setMenuFilter('')}
              className="ui-accent-text font-medium hover:underline"
            >
              Clear filter
            </button>
          </div>
        )}
      </nav>

      {/* Clean Single-Row Footer Dock */}
      <div className="px-3 py-2.5 border-t border-slate-200/70 dark:border-slate-800/80 flex items-center justify-between gap-2 shrink-0">
        <button
          type="button"
          onClick={() => {
            onOpenCustomizer('appearance');
            if (isMobileDrawer) onCloseMobile();
          }}
          className="flex-1 px-2.5 py-1.5 ui-radius-sm text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-slate-950 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800/70 flex items-center gap-2 transition-colors whitespace-nowrap"
        >
          <Palette size={14} className="ui-accent-text shrink-0" />
          <span>Customize Design</span>
        </button>

        {!isMobileDrawer && (
          <div className="flex items-center gap-0.5 shrink-0">
            <button
              type="button"
              onClick={() => onChangeNavLayout('rail')}
              title="Compact Icon Rail"
              aria-label="Compact Icon Rail"
              className="p-1.5 ui-radius-sm text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <Columns2 size={14} />
            </button>
            <button
              type="button"
              onClick={() => onChangeNavLayout('topbar')}
              title="Top Bar Navigation"
              aria-label="Top Bar Navigation"
              className="p-1.5 ui-radius-sm text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <PanelTop size={14} />
            </button>
          </div>
        )}
      </div>
    </div>
  );

  // Compact Icon Rail
  const renderIconRail = () => (
    <aside
      ref={railFlyoutRef}
      aria-label="Compact navigation rail"
      className="hidden lg:flex w-[60px] flex-col items-center border-r border-slate-200/80 dark:border-slate-800/80 shrink-0 relative z-30"
      style={{ backgroundColor: 'var(--ui-surface)' }}
    >
      <div className="h-14 w-full flex items-center justify-center border-b border-slate-200/70 dark:border-slate-800/80">
        <button
          type="button"
          onClick={() => onChangeNavLayout('sidebar')}
          title="Expand sidebar"
          aria-label="Expand sidebar"
          className="w-8 h-8 ui-radius-sm ui-accent-solid flex items-center justify-center hover:opacity-90 transition-opacity"
        >
          <Shield size={15} />
        </button>
      </div>

      <div className="flex-1 w-full py-3 px-2 flex flex-col items-center gap-1 overflow-y-auto custom-scrollbar">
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
                'relative w-9 h-9 ui-radius-sm flex items-center justify-center transition-colors',
                isActive
                  ? 'ui-accent-soft'
                  : 'text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-white'
              )}
            >
              <Icon size={16} />
              {tab.id === 'secmon' && secmonState.totalUnacknowledgedThreats > 0 && (
                <span className="absolute -top-0.5 -right-0.5 min-w-[15px] h-3.5 px-1 rounded-full bg-red-600 text-white text-[9px] font-mono font-bold flex items-center justify-center tabular-nums">
                  {secmonState.totalUnacknowledgedThreats > 9 ? '9+' : secmonState.totalUnacknowledgedThreats}
                </span>
              )}
            </button>
          );
        })}

        <div className="w-6 h-px bg-slate-200 dark:bg-slate-800 my-1.5" />

        {orderedCategories.map((cat) => {
          const catTabs = tabs.filter((t) => t.category === cat);
          if (catTabs.length === 0) return null;
          const FirstIcon = catTabs[0].icon;
          const hasActive = catTabs.some((t) => t.id === activeTab);
          const isOpen = openRailCategory === cat;

          return (
            <button
              key={`rail-cat-${cat}`}
              type="button"
              onClick={() => setOpenRailCategory(isOpen ? null : cat)}
              title={cat}
              aria-label={`Open ${cat} menu`}
              className={cn(
                'w-9 h-9 ui-radius-sm flex items-center justify-center transition-colors',
                isOpen || hasActive
                  ? 'ui-accent-soft'
                  : 'text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-white'
              )}
            >
              <FirstIcon size={15} />
            </button>
          );
        })}
      </div>

      {openRailCategory && (
        <div
          className="fixed left-[68px] top-16 z-50 w-60 ui-surface-card shadow-xl p-2 space-y-0.5 max-h-[75vh] overflow-y-auto custom-scrollbar"
        >
          <div className="px-2.5 py-1.5 flex items-center justify-between border-b border-slate-200/70 dark:border-slate-800 mb-1">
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
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    onSelectTab(tab.id);
                    setOpenRailCategory(null);
                  }}
                  className={cn(
                    'w-full flex items-center gap-2.5 px-2.5 py-2 ui-radius-sm text-xs transition-colors text-left',
                    isActive
                      ? 'ui-accent-soft font-semibold'
                      : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/70 font-medium'
                  )}
                >
                  <Icon size={14} className="shrink-0 opacity-80" />
                  <span className="truncate flex-1">{tab.name}</span>
                </button>
              );
            })}
        </div>
      )}

      <div className="p-2 border-t border-slate-200/70 dark:border-slate-800/80 flex flex-col items-center gap-1">
        <button
          type="button"
          onClick={() => onOpenCustomizer('appearance')}
          title="Customize Design"
          aria-label="Customize Design"
          className="w-9 h-9 ui-radius-sm flex items-center justify-center text-slate-500 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
        >
          <Palette size={15} />
        </button>
      </div>
    </aside>
  );

  return (
    <>
      {navLayout === 'sidebar' && (
        <aside
          style={{ width: `${sidebarWidth}px` }}
          className="hidden lg:flex flex-col shrink-0 relative border-r border-slate-200/80 dark:border-slate-800/80 z-20"
        >
          {renderExpandedSidebarContent(false)}
          <div
            role="separator"
            aria-orientation="vertical"
            aria-label="Resize navigation sidebar"
            title="Drag to resize sidebar"
            onMouseDown={() => setIsResizing(true)}
            className={cn(
              'absolute top-0 right-0 bottom-0 w-1 cursor-col-resize transition-colors z-30',
              isResizing ? 'bg-blue-500/60' : 'hover:bg-slate-400/30 bg-transparent'
            )}
          />
        </aside>
      )}

      {navLayout === 'rail' && renderIconRail()}

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-950/50 backdrop-blur-[2px]"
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
 * CLEAN TOP RIBBON NAVIGATION BAR (Used when navLayout === 'topbar')
 * ========================================================================== */

interface TopNavRibbonProps {
  tabs: NavTabDefinition[];
  orderedCategories: string[];
  activeTab: string;
  pinnedTabIds: string[];
  secmonState: SecMonBadgeState;
  onSelectTab: (tabId: string) => void;
  onNavigateSecmonSection: (section: 'asset_monitor' | 'ping_monitor' | 'threat_timeline' | 'ports' | 'alerts') => void;
  onTogglePinTab: (tabId: string) => void;
  onOpenCustomizer: (section?: CustomizerSection) => void;
}

export function TopNavRibbon({
  tabs,
  orderedCategories,
  activeTab,
  pinnedTabIds,
  onSelectTab,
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

  const categoriesWithTabs = orderedCategories.filter((cat) =>
    tabs.some((t) => t.category === cat)
  );

  return (
    <div
      ref={ribbonRef}
      className="hidden lg:flex items-center justify-between gap-4 px-6 h-11 border-b border-slate-200/80 dark:border-slate-800/80 shrink-0 relative z-20"
      style={{ backgroundColor: 'var(--ui-surface)' }}
    >
      <div className="flex items-center gap-5 overflow-x-auto no-scrollbar">
        {categoriesWithTabs.map((cat) => {
          const catTabs = tabs.filter((t) => t.category === cat);
          const hasActive = catTabs.some((t) => t.id === activeTab);
          const isOpen = openCategory === cat;
          return (
            <button
              key={cat}
              type="button"
              onClick={() => setOpenCategory(isOpen ? null : cat)}
              className={cn(
                'inline-flex items-center gap-1 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0',
                hasActive || isOpen
                  ? 'ui-accent-text font-semibold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-950 dark:hover:text-slate-100'
              )}
            >
              <span>{cat === 'Security Monitoring Service' ? 'Monitoring' : cat}</span>
              <ChevronDown size={12} className={cn('transition-transform opacity-70', isOpen && 'rotate-180')} />
            </button>
          );
        })}
      </div>

      {openCategory && (
        <div className="absolute left-6 top-11 mt-1 z-50 w-72 ui-surface-card shadow-xl p-2 grid grid-cols-1 gap-0.5 max-h-[70vh] overflow-y-auto custom-scrollbar">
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
                      'w-full flex items-center gap-2.5 pl-2.5 pr-7 py-2 ui-radius-sm text-xs transition-colors text-left',
                      isActive
                        ? 'ui-accent-soft font-semibold'
                        : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/70 font-medium'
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

      <button
        type="button"
        onClick={() => onOpenCustomizer('menu')}
        className="text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
      >
        <Sliders size={13} />
        <span>Menus</span>
      </button>
    </div>
  );
}

/* ============================================================================
 * MINIMALIST 3-ZONE TOP HEADER BAR
 * ========================================================================== */

export interface WorkspaceTopBarProps {
  navLayout: NavLayoutMode;
  canvasWidth: CanvasWidthMode;
  dashboardGrid: DashboardGridMode;
  uiDensity: UiDensityMode;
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
  onChangeUiDensity: (mode: UiDensityMode) => void;
  onToggleTheme: () => void;
  onOpenCustomizer: (section?: CustomizerSection) => void;
  onGoHome: () => void;
  alertUnreadCount?: number;
  alertCriticalCount?: number;
  onOpenAlertDrawer?: () => void;
  onOpenCommandPalette?: () => void;
  onOpenDossier?: () => void;
}

export function WorkspaceTopBar({
  navLayout,
  isDark,
  activeTabMeta,
  filteredTabs,
  socAuthInitialized,
  socProtectionEnabled,
  socUser,
  onOpenSocAuthOrCases,
  onOpenMobileMenu,
  onSelectSearchTab,
  onToggleTheme,
  onOpenCustomizer,
  onGoHome,
  alertUnreadCount = 0,
  alertCriticalCount = 0,
  onOpenAlertDrawer,
  onOpenCommandPalette,
  onOpenDossier,
}: WorkspaceTopBarProps) {
  const { tenants, selectedTenantId, selectedTenant, setSelectedTenantId } = useTenant();
  const [tenantMenuOpen, setTenantMenuOpen] = useState(false);
  const tenantMenuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!tenantMenuOpen) return;
    const onDown = (e: MouseEvent) => {
      if (tenantMenuRef.current && !tenantMenuRef.current.contains(e.target as Node)) {
        setTenantMenuOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setTenantMenuOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [tenantMenuOpen]);

  return (
    <header
      className="h-14 border-b border-slate-200/80 dark:border-slate-800/80 flex items-center justify-between px-4 sm:px-6 lg:px-8 gap-6 shrink-0 z-20"
      style={{ backgroundColor: 'var(--ui-surface)' }}
    >
      {/* Zone 1: Mobile Trigger + Clean Breadcrumb */}
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          className="lg:hidden p-2 ui-radius-sm text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0"
          aria-label="Open navigation menu"
        >
          <Menu size={18} />
        </button>

        {navLayout === 'topbar' && (
          <button
            type="button"
            onClick={onGoHome}
            className="hidden lg:flex items-center gap-2 pr-3 mr-1 border-r border-slate-200 dark:border-slate-800 shrink-0"
          >
            <div className="w-7 h-7 ui-radius-sm ui-accent-solid flex items-center justify-center">
              <Shield size={14} />
            </div>
            <span className="font-semibold text-sm tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
              NetSec
            </span>
          </button>
        )}

        <nav aria-label="Breadcrumb" className="flex items-center gap-2 min-w-0 text-sm">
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
          <h2 className="font-semibold text-sm sm:text-[15px] text-slate-900 dark:text-slate-100 truncate whitespace-nowrap">
            {activeTabMeta?.name || 'Overview'}
          </h2>
        </nav>
      </div>

      {/* Zone 2: Unified Command Search + Quick Command Palette Shortcut */}
      <div className="flex-1 flex items-center justify-center gap-2 max-w-md min-w-0">
        <div className="flex-1 min-w-0">
          <GlobalHeaderSearch tabs={filteredTabs} onSelectTab={onSelectSearchTab} />
        </div>
        {onOpenDossier && (
          <button
            type="button"
            data-testid="topbar-dossier-trigger"
            onClick={onOpenDossier}
            className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1.5 ui-radius-sm border border-slate-200/90 dark:border-slate-800 text-[11px] font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100/80 dark:hover:bg-slate-800/70 transition-colors shrink-0 whitespace-nowrap"
            title="Open Unified 360° Target & Asset Dossier"
          >
            <Radar size={12} className="ui-accent-text" />
            <span>360° Dossier</span>
          </button>
        )}
        {onOpenCommandPalette && (
          <button
            type="button"
            data-testid="command-palette-trigger"
            onClick={onOpenCommandPalette}
            className="hidden sm:inline-flex items-center gap-1 px-2 py-1.5 ui-radius-sm border border-slate-200/90 dark:border-slate-800 text-[11px] font-mono text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100/80 dark:hover:bg-slate-800/70 transition-colors shrink-0 whitespace-nowrap"
            title="Open Command Palette (⌘K / Ctrl+K)"
          >
            <Command size={11} />
            <span>K</span>
          </button>
        )}
      </div>

      {/* Zone 3: Global Tenant Scope, Minimal Utility Actions + Customize Design Trigger */}
      <div className="flex items-center gap-1.5 shrink-0">
        {tenants.length > 0 && (
          <div ref={tenantMenuRef} className="relative hidden md:block">
            <button
              type="button"
              data-testid="global-tenant-switcher"
              onClick={() => setTenantMenuOpen((v) => !v)}
              className={cn(
                'px-2.5 py-1.5 ui-radius-sm text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 border',
                selectedTenant
                  ? 'ui-accent-soft ui-accent-border'
                  : 'border-slate-200/80 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100/80 dark:hover:bg-slate-800/70'
              )}
              title="Scope modules and KPIs to a corporate tenant"
            >
              <Building2 size={13} className="shrink-0 opacity-80" />
              <span className="max-w-[140px] truncate">
                {selectedTenant ? selectedTenant.name : 'All Tenants'}
              </span>
              <ChevronDown size={11} className="opacity-65 shrink-0" />
            </button>

            {tenantMenuOpen && (
              <div className="absolute right-0 top-full mt-1.5 z-50 w-72 ui-surface-card shadow-xl p-1.5 space-y-0.5 text-xs">
                <div className="px-2.5 py-1.5 text-[11px] font-medium text-slate-400 dark:text-slate-500">
                  Tenant Scope
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedTenantId('all');
                    setTenantMenuOpen(false);
                  }}
                  className={cn(
                    'w-full px-2.5 py-2 ui-radius-sm text-left flex items-center justify-between gap-2 transition-colors',
                    selectedTenantId === 'all'
                      ? 'ui-accent-soft font-semibold'
                      : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800/70'
                  )}
                >
                  <div>
                    <div>All Corporate Tenants</div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 font-normal">
                      {tenants.length} organizations · Unified view
                    </div>
                  </div>
                  {selectedTenantId === 'all' && <Check size={13} className="shrink-0" />}
                </button>
                <div className="my-1 border-t border-slate-200/70 dark:border-slate-800" />
                {tenants.map((tenant) => {
                  const active = selectedTenantId === tenant.id;
                  return (
                    <button
                      key={tenant.id}
                      type="button"
                      onClick={() => {
                        setSelectedTenantId(tenant.id);
                        setTenantMenuOpen(false);
                      }}
                      className={cn(
                        'w-full px-2.5 py-2 ui-radius-sm text-left flex items-center justify-between gap-2 transition-colors',
                        active
                          ? 'ui-accent-soft font-semibold'
                          : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800/70'
                      )}
                    >
                      <div className="min-w-0">
                        <div className="truncate">{tenant.name}</div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 font-normal truncate">
                          {tenant.slaTier} · {tenant.environment}
                        </div>
                      </div>
                      {active && <Check size={13} className="shrink-0" />}
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        )}
        {onOpenAlertDrawer && (
          <button
            type="button"
            data-testid="global-alert-drawer-trigger"
            onClick={onOpenAlertDrawer}
            className={cn(
              'relative px-2.5 py-1.5 ui-radius-sm text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0',
              alertCriticalCount > 0
                ? 'bg-red-500/10 text-red-700 dark:text-red-300 hover:bg-red-500/15'
                : alertUnreadCount > 0
                ? 'bg-amber-500/10 text-amber-700 dark:text-amber-300 hover:bg-amber-500/15'
                : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800/70'
            )}
            title="Escalation & Approval Inbox"
            aria-label={`Alerts (${alertUnreadCount} unread)`}
          >
            <Bell size={15} />
            {alertUnreadCount > 0 && (
              <span className="font-mono tabular-nums text-[11px] font-semibold">
                {alertUnreadCount > 99 ? '99+' : alertUnreadCount}
              </span>
            )}
          </button>
        )}

        <button
          type="button"
          onClick={onOpenSocAuthOrCases}
          className={cn(
            'px-2.5 py-1.5 ui-radius-sm text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0',
            socUser
              ? 'text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800/70'
              : !socAuthInitialized
              ? 'text-amber-700 dark:text-amber-300 bg-amber-500/10 hover:bg-amber-500/15'
              : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/70'
          )}
          title="Operator Authentication"
        >
          {socProtectionEnabled ? <Lock size={13} /> : <Unlock size={13} />}
          <span className="hidden sm:inline">
            {socUser ? socUser.username : !socAuthInitialized ? 'Setup Admin' : 'Sign In'}
          </span>
        </button>

        <button
          type="button"
          onClick={onToggleTheme}
          className="p-2 text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800/70 ui-radius-sm transition-colors shrink-0"
          title={isDark ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
          aria-label={isDark ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
        >
          {isDark ? <Sun size={16} /> : <Moon size={16} />}
        </button>

        <button
          type="button"
          data-testid="workspace-layout-trigger"
          onClick={() => onOpenCustomizer('appearance')}
          className="ml-1 px-3 py-1.5 ui-radius-sm ui-accent-solid text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0"
          title="Customize design, colors, menus, and dashboard layout"
        >
          <Palette size={13} />
          <span>Customize</span>
        </button>
      </div>
    </header>
  );
}
