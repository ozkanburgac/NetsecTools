import React, { useState, useEffect, useMemo, useRef } from 'react';
import {
  Search,
  Building2,
  Palette,
  LayoutGrid,
  Repeat,
  Sun,
  Moon,
  ArrowRight,
  CornerDownLeft,
  X,
  Radar,
} from 'lucide-react';
import { useTenant } from '../context/TenantContext';
import { DESIGN_PRESETS, type DashboardViewTab, type DesignPreset } from '../hooks/useWorkspaceNavigation';
import type { NavTabDefinition } from './WorkspaceNavigation';

interface CommandItem {
  id: string;
  group: 'Modules' | 'Dashboard Views' | 'Tenants' | 'Design & Actions';
  label: string;
  sublabel?: string;
  keywords: string;
  icon: React.ReactNode;
  onSelect: () => void;
}

interface GlobalCommandPaletteProps {
  isOpen: boolean;
  onClose: () => void;
  tabs: NavTabDefinition[];
  dashboardViews: DashboardViewTab[];
  isDark: boolean;
  onSelectTab: (tabId: string) => void;
  onSelectDashboardView: (viewId: string) => void;
  onApplyDesignPreset: (preset: DesignPreset) => void;
  onToggleTheme: () => void;
  onOpenCustomizer: () => void;
  onOpenScheduler: () => void;
  onOpenDossier?: (target?: string) => void;
}

export default function GlobalCommandPalette({
  isOpen,
  onClose,
  tabs,
  dashboardViews,
  isDark,
  onSelectTab,
  onSelectDashboardView,
  onApplyDesignPreset,
  onToggleTheme,
  onOpenCustomizer,
  onOpenScheduler,
  onOpenDossier,
}: GlobalCommandPaletteProps) {
  const { tenants, selectedTenantId, setSelectedTenantId } = useTenant();
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (isOpen) {
      setQuery('');
      setActiveIndex(0);
      setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [isOpen]);

  const items = useMemo<CommandItem[]>(() => {
    const list: CommandItem[] = [];

    // 1. Quick Design & Operational Actions
    if (onOpenDossier) {
      list.push({
        id: 'action-target-dossier',
        group: 'Design & Actions',
        label: 'Open 360° Target & Asset Dossier',
        sublabel: 'Correlate DNS, email posture, IOCs, CMDB, SIEM logs & SOC cases',
        keywords: 'dossier 360 target asset inspect ip domain lookup',
        icon: <Radar size={14} className="ui-accent-text" />,
        onSelect: () => {
          onClose();
          onOpenDossier();
        },
      });
    }
    list.push(
      {
        id: 'action-scheduler',
        group: 'Design & Actions',
        label: 'Open Automated Job Scheduler',
        sublabel: 'Recurring BAS drills, STIX sync, CMDB & CIS audits',
        keywords: 'scheduler cron jobs automation bas stix cmdb cis',
        icon: <Repeat size={14} className="ui-accent-text" />,
        onSelect: () => {
          onClose();
          onOpenScheduler();
        },
      },
      {
        id: 'action-design-studio',
        group: 'Design & Actions',
        label: 'Customize Design & Workspace Studio',
        sublabel: 'Colors, surfaces, corner radius, typography & menus',
        keywords: 'customize theme design studio palette colors layout',
        icon: <Palette size={14} className="ui-accent-text" />,
        onSelect: () => {
          onClose();
          onOpenCustomizer();
        },
      },
      {
        id: 'action-toggle-theme',
        group: 'Design & Actions',
        label: isDark ? 'Switch to Light Mode' : 'Switch to Dark Mode',
        sublabel: 'Toggle workspace color polarity',
        keywords: 'theme dark light mode polarity',
        icon: isDark ? <Sun size={14} className="text-amber-500" /> : <Moon size={14} className="text-slate-500" />,
        onSelect: () => {
          onToggleTheme();
          onClose();
        },
      }
    );

    for (const preset of DESIGN_PRESETS) {
      list.push({
        id: `preset-${preset.id}`,
        group: 'Design & Actions',
        label: `Apply Preset: ${preset.name}`,
        sublabel: preset.description,
        keywords: `preset style design ${preset.name} ${preset.description}`,
        icon: <Palette size={14} className="text-slate-400" />,
        onSelect: () => {
          onApplyDesignPreset(preset);
          onClose();
        },
      });
    }

    // 2. Dashboard Views
    for (const view of dashboardViews) {
      list.push({
        id: `view-${view.id}`,
        group: 'Dashboard Views',
        label: `Dashboard View: ${view.name}`,
        sublabel: `${view.widgetIds.length} active widgets`,
        keywords: `dashboard view tab ${view.name}`,
        icon: <LayoutGrid size={14} className="text-slate-400" />,
        onSelect: () => {
          onSelectDashboardView(view.id);
          onClose();
        },
      });
    }

    // 3. Tenant Scope Switching
    list.push({
      id: 'tenant-all',
      group: 'Tenants',
      label: 'Scope: All Corporate Tenants',
      sublabel: selectedTenantId === 'all' ? 'Active scope' : 'Unified view across organizations',
      keywords: 'tenant scope all organizations multi-tenant',
      icon: <Building2 size={14} className="text-slate-400" />,
      onSelect: () => {
        setSelectedTenantId('all');
        onClose();
      },
    });

    for (const t of tenants) {
      list.push({
        id: `tenant-${t.id}`,
        group: 'Tenants',
        label: `Scope: ${t.name}`,
        sublabel: `${t.slaTier} · ${t.environment}${selectedTenantId === t.id ? ' · Active' : ''}`,
        keywords: `tenant client organization ${t.name} ${t.industry} ${t.environment}`,
        icon: <Building2 size={14} className="ui-accent-text" />,
        onSelect: () => {
          setSelectedTenantId(t.id);
          onClose();
        },
      });
    }

    // 4. All Security Modules
    for (const tab of tabs) {
      const Icon = tab.icon;
      list.push({
        id: `mod-${tab.id}`,
        group: 'Modules',
        label: tab.name,
        sublabel: tab.category,
        keywords: `module tool ${tab.name} ${tab.category} ${tab.id}`,
        icon: <Icon size={14} className="text-slate-400" />,
        onSelect: () => {
          onSelectTab(tab.id);
          onClose();
        },
      });
    }

    return list;
  }, [
    tabs,
    dashboardViews,
    tenants,
    selectedTenantId,
    isDark,
    onSelectTab,
    onSelectDashboardView,
    onApplyDesignPreset,
    onToggleTheme,
    onOpenCustomizer,
    onOpenScheduler,
    onOpenDossier,
    setSelectedTenantId,
    onClose,
  ]);

  const filtered = useMemo(() => {
    const raw = query.trim();
    const q = raw.toLowerCase();
    if (!q) return items.slice(0, 14);
    const tokens = q.split(/\s+/).filter(Boolean);
    const matched = items
      .filter((item) => {
        const hay = `${item.label} ${item.sublabel || ''} ${item.keywords}`.toLowerCase();
        return tokens.every((tok) => hay.includes(tok));
      })
      .slice(0, 18);

    const looksLikeTarget =
      Boolean(onOpenDossier) &&
      !raw.includes(' ') &&
      (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(raw) || /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(raw));

    if (looksLikeTarget && onOpenDossier) {
      return [
        {
          id: `dynamic-dossier-${raw}`,
          group: 'Design & Actions' as const,
          label: `Inspect "${raw}" in 360° Target Dossier`,
          sublabel: 'DNS, Email Posture, IOC Intel, CMDB, SIEM & SOC Cases',
          keywords: raw,
          icon: <Radar size={14} className="ui-accent-text" />,
          onSelect: () => {
            onClose();
            onOpenDossier(raw);
          },
        },
        ...matched,
      ];
    }

    return matched;
  }, [items, query, onOpenDossier, onClose]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        setActiveIndex((prev) => (filtered.length > 0 ? (prev + 1) % filtered.length : 0));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setActiveIndex((prev) => (filtered.length > 0 ? (prev - 1 + filtered.length) % filtered.length : 0));
      } else if (e.key === 'Enter' && filtered[activeIndex]) {
        e.preventDefault();
        filtered[activeIndex].onSelect();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, filtered, activeIndex, onClose]);

  if (!isOpen) return null;

  return (
    <div
      data-testid="global-command-palette"
      className="fixed inset-0 z-50 flex items-start justify-center pt-[12vh] px-4 bg-slate-950/50 backdrop-blur-[2px]"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-xl ui-surface-card shadow-2xl overflow-hidden">
        {/* Search Input Row */}
        <div className="flex items-center gap-3 px-4 py-3.5 border-b border-slate-200/80 dark:border-slate-800/80">
          <Search size={16} className="text-slate-400 shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to module, switch tenant, apply design preset, or run scheduler..."
            className="flex-1 bg-transparent text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 ui-radius-sm transition-colors"
            aria-label="Close command palette"
          >
            <X size={15} />
          </button>
        </div>

        {/* Results */}
        <div className="max-h-[54vh] overflow-y-auto custom-scrollbar p-2 space-y-0.5">
          {filtered.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-500 dark:text-slate-400">
              No matching modules, tenants, or actions for "{query}".
            </div>
          ) : (
            filtered.map((item, idx) => {
              const isSelected = idx === activeIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={item.onSelect}
                  className={`w-full px-3 py-2.5 ui-radius-sm text-left flex items-center justify-between gap-3 transition-colors ${
                    isSelected
                      ? 'ui-accent-soft'
                      : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100/80 dark:hover:bg-slate-800/60'
                  }`}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <span className="shrink-0">{item.icon}</span>
                    <div className="min-w-0">
                      <div className="text-xs font-medium truncate">{item.label}</div>
                      {item.sublabel && (
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                          {item.sublabel}
                        </div>
                      )}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="text-[10px] text-slate-400 dark:text-slate-500 whitespace-nowrap">
                      {item.group}
                    </span>
                    {isSelected && <ArrowRight size={12} className="shrink-0 opacity-80" />}
                  </div>
                </button>
              );
            })
          )}
        </div>

        {/* Quiet Keyboard Hint Footer */}
        <div className="px-4 py-2 border-t border-slate-200/70 dark:border-slate-800/80 flex items-center justify-between text-[11px] text-slate-400 dark:text-slate-500">
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1">
              <CornerDownLeft size={11} /> Select
            </span>
            <span>↑↓ Navigate</span>
            <span>Esc Close</span>
          </div>
          <span className="font-mono">⌘K / Ctrl+K</span>
        </div>
      </div>
    </div>
  );
}
