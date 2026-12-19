import React, { useState, useMemo } from 'react';
import { Settings2, Check, LayoutDashboard, Sliders, X, EyeOff, Search, GripVertical, ArrowUp, ArrowDown } from 'lucide-react';
import { reorderIdList } from './DashboardWidgetFrame';

export interface SidebarTabItem {
  id: string;
  name: string;
  category?: string;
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
  onToggleWidget: (widgetId: string) => void;
  onReorderWidgets: (newOrder: string[]) => void;
  onResetWidgets: () => void;
  onSelectAllWidgets: () => void;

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
  onToggleWidget,
  onReorderWidgets,
  onResetWidgets,
  onSelectAllWidgets,
  isOpen,
  onClose
}: DashboardCustomizerProps) {
  const [activeTabSection, setActiveTabSection] = useState<'sidebar' | 'dashboard'>('sidebar');
  const [searchQuery, setSearchQuery] = useState('');
  const [draggedWidgetId, setDraggedWidgetId] = useState<string | null>(null);
  const [dropTarget, setDropTarget] = useState<{ id: string; position: 'before' | 'after' } | null>(null);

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

  const filteredCustomizerTabs = allTabs.filter(t =>
    t.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
    (t.category && t.category.toLowerCase().includes(searchQuery.toLowerCase()))
  );

  const filteredWidgets = orderedWidgets.filter(w =>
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

  return (
    <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 max-w-2xl w-full shadow-2xl space-y-5 max-h-[85vh] overflow-y-auto">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800 pb-4">
          <div>
            <h3 className="font-bold text-zinc-900 dark:text-zinc-100 text-lg flex items-center gap-2">
              <Settings2 className="text-emerald-500" size={22} />
              Flexible Menu & Dashboard Service Manager
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-0.5">
              Select which services are active in your sidebar and drag widgets to set their Dashboard order.
            </p>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 text-zinc-400 hover:text-zinc-100 transition-colors rounded-lg hover:bg-zinc-100 dark:hover:bg-zinc-800"
          >
            <X size={18} />
          </button>
        </div>

        {/* Section Navigation Tabs */}
        <div className="flex items-center justify-between gap-2 border-b border-zinc-200 dark:border-zinc-800 pb-3 text-xs">
          <div className="flex items-center gap-2">
            <button
              onClick={() => setActiveTabSection('sidebar')}
              className={`px-4 py-2 rounded-xl font-bold transition-all flex items-center gap-2 ${
                activeTabSection === 'sidebar'
                  ? 'bg-emerald-600 text-white shadow-md'
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200 dark:hover:bg-zinc-700'
              }`}
            >
              <Sliders size={15} />
              Sidebar Menu Tools ({enabledTabIds.length}/{allTabs.length})
            </button>

            <button
              onClick={() => setActiveTabSection('dashboard')}
              className={`px-4 py-2 rounded-xl font-bold transition-all flex items-center gap-2 ${
                activeTabSection === 'dashboard'
                  ? 'bg-emerald-600 text-white shadow-md'
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200 dark:hover:bg-zinc-700'
              }`}
            >
              <LayoutDashboard size={15} />
              Dashboard Widgets ({enabledWidgetIds.length}/{ALL_DASHBOARD_WIDGETS.length})
            </button>
          </div>
        </div>

        {/* Filter Search Input */}
        <div className="relative text-xs">
          <Search size={14} className="absolute left-3 top-2.5 text-zinc-400" />
          <input
            type="text"
            placeholder="Search tools or services..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full pl-9 pr-3 py-2 bg-zinc-50 dark:bg-zinc-800/80 border border-zinc-200 dark:border-zinc-700 rounded-xl text-zinc-800 dark:text-zinc-200 focus:outline-none focus:ring-2 focus:ring-emerald-500"
          />
        </div>

        {/* Section 1: Sidebar Menu Tools Customization */}
        {activeTabSection === 'sidebar' && (
          <div className="space-y-4 text-xs">
            <div className="flex items-center justify-between text-[11px]">
              <div className="flex items-center gap-2">
                <button
                  onClick={onSelectAllTabs}
                  className="px-2.5 py-1 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 rounded-lg font-bold hover:bg-emerald-500/20 transition-colors"
                >
                  Enable All Tools
                </button>
                <button
                  onClick={onResetTabs}
                  className="px-2.5 py-1 bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 rounded-lg font-bold hover:bg-zinc-200 dark:hover:bg-zinc-700 transition-colors"
                >
                  Reset Defaults
                </button>
              </div>
              <span className="text-zinc-400 font-semibold">{enabledTabIds.length} tools visible in sidebar</span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 max-h-96 overflow-y-auto pr-1">
              {filteredCustomizerTabs.map((tab) => {
                const Icon = tab.icon;
                const enabled = isTabEnabled(tab.id);
                const isDashboard = tab.id === 'dashboard';

                return (
                  <div
                    key={tab.id}
                    onClick={() => !isDashboard && onToggleTab(tab.id)}
                    className={`p-3 rounded-xl border transition-all flex items-center justify-between gap-2 ${
                      isDashboard
                        ? 'bg-zinc-100 dark:bg-zinc-800 border-zinc-300 dark:border-zinc-700 cursor-not-allowed opacity-80'
                        : enabled
                        ? 'bg-emerald-500/10 border-emerald-500/30 cursor-pointer'
                        : 'bg-zinc-50 dark:bg-zinc-800/40 border-zinc-200 dark:border-zinc-800 cursor-pointer opacity-60 hover:opacity-100'
                    }`}
                  >
                    <div className="flex items-center gap-2.5">
                      <div className={`p-1.5 rounded-lg ${enabled ? 'text-emerald-500 bg-emerald-500/10' : 'text-zinc-400 bg-zinc-200 dark:bg-zinc-800'}`}>
                        <Icon size={16} />
                      </div>
                      <div>
                        <div className="font-bold text-zinc-800 dark:text-zinc-200">
                          {tab.name}
                        </div>
                        {tab.category && (
                          <div className="text-[9px] text-zinc-500 uppercase font-semibold">{tab.category}</div>
                        )}
                      </div>
                    </div>

                    {isDashboard ? (
                      <span className="text-[10px] text-zinc-400 font-bold uppercase">Always Main</span>
                    ) : (
                      <div className={`p-1 rounded-md border ${
                        enabled ? 'bg-emerald-600 text-white border-emerald-600' : 'bg-zinc-200 dark:bg-zinc-800 text-zinc-400 border-zinc-300 dark:border-zinc-700'
                      }`}>
                        {enabled ? <Check size={12} /> : <EyeOff size={12} />}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Section 2: Dashboard Widgets Customization & Drag-and-Drop Order */}
        {activeTabSection === 'dashboard' && (
          <div className="space-y-4 text-xs">
            <div className="flex items-center justify-between text-[11px] flex-wrap gap-2">
              <div className="flex items-center gap-2">
                <button
                  onClick={onSelectAllWidgets}
                  className="px-2.5 py-1 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 rounded-lg font-bold hover:bg-emerald-500/20 transition-colors"
                >
                  Enable All Widgets
                </button>
                <button
                  onClick={onResetWidgets}
                  className="px-2.5 py-1 bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 rounded-lg font-bold hover:bg-zinc-200 dark:hover:bg-zinc-700 transition-colors"
                >
                  Reset Layout & Defaults
                </button>
              </div>
              <span className="text-zinc-400 font-semibold">
                {enabledWidgetIds.length} active · Drag rows to reorder
              </span>
            </div>

            <div className="space-y-2.5 max-h-96 overflow-y-auto pr-1">
              {filteredWidgets.map((widget) => {
                const enabled = isWidgetEnabled(widget.id);
                const fullOrder = orderedWidgets.map((w) => w.id);
                const orderIdx = fullOrder.indexOf(widget.id);
                const isDragging = draggedWidgetId === widget.id;
                const dropPos = dropTarget?.id === widget.id ? dropTarget.position : null;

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
                    className={`relative p-3.5 rounded-2xl border transition-all flex items-center justify-between gap-3 cursor-grab active:cursor-grabbing ${
                      isDragging
                        ? 'opacity-45 ring-2 ring-emerald-500'
                        : enabled
                        ? 'bg-emerald-500/10 border-emerald-500/30'
                        : 'bg-zinc-50 dark:bg-zinc-800/40 border-zinc-200 dark:border-zinc-800 opacity-65 hover:opacity-100'
                    }`}
                  >
                    {dropPos === 'before' && (
                      <div className="absolute -top-1.5 left-2 right-2 h-0.5 rounded-full bg-emerald-500 pointer-events-none" />
                    )}

                    <div className="flex items-start gap-2.5 min-w-0">
                      <div className="pt-1 text-zinc-400 shrink-0">
                        <GripVertical size={16} />
                      </div>
                      <div className="space-y-0.5 min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-[10px] font-mono font-bold px-1.5 py-0.5 rounded bg-zinc-200 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300">
                            #{orderIdx + 1}
                          </span>
                          <span className="font-bold text-zinc-900 dark:text-zinc-100 text-sm">
                            {widget.name}
                          </span>
                          <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-zinc-200 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 font-semibold">
                            {widget.category}
                          </span>
                        </div>
                        <p className="text-zinc-500 text-[11px] leading-relaxed">
                          {widget.description}
                        </p>
                      </div>
                    </div>

                    <div className="flex items-center gap-1 shrink-0">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          moveWidgetByStep(widget.id, -1);
                        }}
                        disabled={orderIdx === 0}
                        title="Move up"
                        className="p-1.5 rounded-lg text-zinc-400 hover:text-emerald-500 hover:bg-zinc-200 dark:hover:bg-zinc-800 disabled:opacity-30 disabled:pointer-events-none"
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
                        className="p-1.5 rounded-lg text-zinc-400 hover:text-emerald-500 hover:bg-zinc-200 dark:hover:bg-zinc-800 disabled:opacity-30 disabled:pointer-events-none"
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
                        className={`p-2 rounded-xl border transition-colors ${
                          enabled
                            ? 'bg-emerald-600 text-white border-emerald-600'
                            : 'bg-zinc-200 dark:bg-zinc-800 text-zinc-400 border-zinc-300 dark:border-zinc-700'
                        }`}
                      >
                        {enabled ? <Check size={16} /> : <EyeOff size={16} />}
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

        {/* Footer Actions */}
        <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 flex items-center justify-end">
          <button
            onClick={onClose}
            className="px-6 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-white font-bold rounded-xl text-xs shadow-md transition-colors"
          >
            Apply & Close
          </button>
        </div>
      </div>
    </div>
  );
}
