import React from 'react';
import {
  Sliders,
  Eye,
  EyeOff,
  ArrowUp,
  ArrowDown,
  RotateCcw,
  LayoutGrid,
  Rows3,
  Columns2,
  X,
} from 'lucide-react';
import { useSecurityMonitor } from '../context/SecurityMonitorContext';
import {
  SECMON_PANELS,
  type SecMonDensity,
  type SecMonLayoutMode,
  type SecMonPortGridCols,
} from '../utils/secmonScope';

export default function SecMonCustomizeDrawer({
  isOpen,
  onClose,
}: {
  isOpen: boolean;
  onClose: () => void;
}) {
  const {
    uiConfig,
    updateUiConfig,
    togglePanelVisibility,
    movePanelStep,
    resetUiConfig,
  } = useSecurityMonitor();

  if (!isOpen) return null;

  const panelMetaMap = new Map(SECMON_PANELS.map((p) => [p.id, p]));

  return (
    <div
      data-testid="secmon-customize-drawer"
      className="bg-slate-50 dark:bg-slate-950 border border-blue-500/30 rounded-2xl p-5 space-y-5 shadow-xs"
    >
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3.5">
        <div className="flex items-center gap-2.5">
          <div className="p-2 rounded-xl bg-blue-500/10 text-blue-600 dark:text-blue-400">
            <Sliders size={16} />
          </div>
          <div>
            <h4 className="text-sm font-bold text-slate-900 dark:text-slate-100">
              Customize Security Monitoring Workspace
            </h4>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Show, hide, reorder modules, adjust density, or switch between stacked and split layouts. Changes save automatically.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={resetUiConfig}
            data-testid="secmon-reset-ui-btn"
            className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 flex items-center gap-1.5"
          >
            <RotateCcw size={13} /> Reset Layout
          </button>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-xl text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-200/60 dark:hover:bg-slate-800"
            aria-label="Close UI customizer"
          >
            <X size={16} />
          </button>
        </div>
      </div>

      {/* Layout Mode, Density, Port Grid Controls */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
        <div className="space-y-1.5">
          <div className="font-bold text-slate-700 dark:text-slate-300">Workspace Layout</div>
          <div className="grid grid-cols-2 gap-1.5">
            {(
              [
                { id: 'stack', label: 'Single Stack', icon: Rows3 },
                { id: 'split', label: '2-Col Split', icon: Columns2 },
              ] as { id: SecMonLayoutMode; label: string; icon: any }[]
            ).map((opt) => {
              const Icon = opt.icon;
              const active = uiConfig.layoutMode === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => updateUiConfig({ layoutMode: opt.id })}
                  data-testid={`secmon-layout-${opt.id}`}
                  className={`px-3 py-2 rounded-xl font-bold border flex items-center justify-center gap-1.5 transition-colors ${
                    active
                      ? 'bg-blue-600 text-white border-blue-500'
                      : 'bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800'
                  }`}
                >
                  <Icon size={13} /> {opt.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="space-y-1.5">
          <div className="font-bold text-slate-700 dark:text-slate-300">UI Density</div>
          <div className="grid grid-cols-2 gap-1.5">
            {(['comfortable', 'compact'] as SecMonDensity[]).map((mode) => {
              const active = uiConfig.density === mode;
              return (
                <button
                  key={mode}
                  type="button"
                  onClick={() => updateUiConfig({ density: mode })}
                  data-testid={`secmon-density-${mode}`}
                  className={`px-3 py-2 rounded-xl font-bold border capitalize transition-colors ${
                    active
                      ? 'bg-blue-600 text-white border-blue-500'
                      : 'bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800'
                  }`}
                >
                  {mode}
                </button>
              );
            })}
          </div>
        </div>

        <div className="space-y-1.5">
          <div className="font-bold text-slate-700 dark:text-slate-300 flex items-center gap-1">
            <LayoutGrid size={13} className="text-blue-600 dark:text-blue-400" /> Ports Grid Columns
          </div>
          <div className="grid grid-cols-4 gap-1.5">
            {(['auto', '4', '6', '8'] as SecMonPortGridCols[]).map((cols) => {
              const active = uiConfig.portGridCols === cols;
              return (
                <button
                  key={cols}
                  type="button"
                  onClick={() => updateUiConfig({ portGridCols: cols })}
                  className={`px-2 py-2 rounded-xl font-bold border uppercase transition-colors ${
                    active
                      ? 'bg-blue-600 text-white border-blue-500'
                      : 'bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800'
                  }`}
                >
                  {cols}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Panel Visibility & Order */}
      <div className="space-y-2">
        <div className="text-xs font-bold text-slate-700 dark:text-slate-300">
          Modules Visibility &amp; Order (also supports drag-and-drop on panel headers)
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
          {uiConfig.panelOrder.map((panelId, idx) => {
            const meta = panelMetaMap.get(panelId);
            if (!meta) return null;
            const isHidden = uiConfig.hiddenPanels.includes(panelId);
            return (
              <div
                key={panelId}
                className={`p-3 rounded-xl border flex items-center justify-between gap-2 transition-colors ${
                  isHidden
                    ? 'bg-slate-100/70 dark:bg-slate-900/40 border-slate-200 dark:border-slate-800 opacity-65'
                    : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800'
                }`}
              >
                <div className="min-w-0">
                  <div className="text-xs font-bold text-slate-900 dark:text-slate-100 truncate">
                    {meta.label}
                  </div>
                  <div className="text-[11px] text-slate-500 truncate">{meta.description}</div>
                </div>

                <div className="flex items-center gap-1 shrink-0">
                  <button
                    type="button"
                    onClick={() => movePanelStep(panelId, -1)}
                    disabled={idx === 0}
                    className="p-1.5 rounded-lg text-slate-400 hover:text-blue-600 dark:hover:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-30"
                    title="Move panel up"
                  >
                    <ArrowUp size={14} />
                  </button>
                  <button
                    type="button"
                    onClick={() => movePanelStep(panelId, 1)}
                    disabled={idx === uiConfig.panelOrder.length - 1}
                    className="p-1.5 rounded-lg text-slate-400 hover:text-blue-600 dark:hover:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-30"
                    title="Move panel down"
                  >
                    <ArrowDown size={14} />
                  </button>
                  <button
                    type="button"
                    onClick={() => togglePanelVisibility(panelId)}
                    data-testid={`toggle-panel-${panelId}`}
                    className={`px-2.5 py-1.5 rounded-lg text-[11px] font-bold border flex items-center gap-1 transition-colors ${
                      isHidden
                        ? 'bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border-slate-300 dark:border-slate-700'
                        : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/30'
                    }`}
                  >
                    {isHidden ? <EyeOff size={12} /> : <Eye size={12} />}
                    {isHidden ? 'Hidden' : 'Visible'}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
