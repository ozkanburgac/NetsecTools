import React, { useRef } from 'react';
import { GripVertical, ArrowUp, ArrowDown, EyeOff, Columns2, Maximize2 } from 'lucide-react';
import type { WidgetSpanMode } from '../hooks/useWorkspaceNavigation';

export function reorderIdList(
  list: string[],
  draggedId: string,
  targetId: string,
  position: 'before' | 'after'
): string[] {
  if (draggedId === targetId) return list;
  const fromIdx = list.indexOf(draggedId);
  const toIdx = list.indexOf(targetId);
  if (fromIdx === -1 || toIdx === -1) return list;
  const next = list.filter((id) => id !== draggedId);
  const targetIdx = next.indexOf(targetId);
  const insertIdx = position === 'before' ? targetIdx : targetIdx + 1;
  next.splice(insertIdx, 0, draggedId);
  return next;
}

interface DashboardWidgetFrameProps {
  key?: string | number;
  widgetId: string;
  title: string;
  description?: string;
  category: string;
  index: number;
  total: number;
  isCompactReorder: boolean;
  showFrameHeader?: boolean;
  isDragging: boolean;
  dropPosition: 'before' | 'after' | null;
  spanMode?: WidgetSpanMode;
  showSpanToggle?: boolean;
  onToggleSpan?: (widgetId: string) => void;
  onDragStart: (widgetId: string, e: React.DragEvent<HTMLDivElement>) => void;
  onDragOver: (widgetId: string, e: React.DragEvent<HTMLDivElement>) => void;
  onDragLeave: (widgetId: string, e: React.DragEvent<HTMLDivElement>) => void;
  onDrop: (widgetId: string, e: React.DragEvent<HTMLDivElement>) => void;
  onDragEnd: () => void;
  onMoveUp: (widgetId: string) => void;
  onMoveDown: (widgetId: string) => void;
  onHide: (widgetId: string) => void;
  children: React.ReactNode;
}

export default function DashboardWidgetFrame({
  widgetId,
  title,
  description,
  category,
  index,
  total,
  isCompactReorder,
  showFrameHeader = false,
  isDragging,
  dropPosition,
  spanMode = 'full',
  showSpanToggle = false,
  onToggleSpan,
  onDragStart,
  onDragOver,
  onDragLeave,
  onDrop,
  onDragEnd,
  onMoveUp,
  onMoveDown,
  onHide,
  children,
}: DashboardWidgetFrameProps) {
  const wrapperRef = useRef<HTMLDivElement | null>(null);

  const armDrag = () => {
    if (wrapperRef.current) {
      wrapperRef.current.draggable = true;
    }
  };

  const disarmDrag = () => {
    if (wrapperRef.current && !isCompactReorder) {
      wrapperRef.current.draggable = false;
    }
  };

  return (
    <div
      ref={wrapperRef}
      data-widget-id={widgetId}
      draggable={isCompactReorder}
      onDragStart={(e) => onDragStart(widgetId, e)}
      onDragOver={(e) => onDragOver(widgetId, e)}
      onDragLeave={(e) => onDragLeave(widgetId, e)}
      onDrop={(e) => {
        disarmDrag();
        onDrop(widgetId, e);
      }}
      onDragEnd={() => {
        disarmDrag();
        onDragEnd();
      }}
      className={`group/frame relative ui-radius transition-all duration-150 ${
        !isCompactReorder && showSpanToggle
          ? spanMode === 'half'
            ? 'xl:col-span-6'
            : 'xl:col-span-12'
          : 'xl:col-span-12'
      } ${
        isDragging
          ? 'opacity-45 scale-[0.99] ring-2 ring-blue-500/60'
          : dropPosition
          ? 'ring-2 ring-blue-500/40'
          : ''
      }`}
    >
      {dropPosition === 'before' && (
        <div
          aria-hidden="true"
          className="absolute -top-2.5 left-2 right-2 h-0.5 rounded-full bg-blue-500 z-30 pointer-events-none"
        />
      )}

      {isCompactReorder ? (
        <div
          onMouseDown={armDrag}
          className="ui-surface-card p-4 flex items-center justify-between gap-4 cursor-grab active:cursor-grabbing hover:border-slate-400/60 dark:hover:border-slate-600 transition-colors"
        >
          <div className="flex items-center gap-3 min-w-0">
            <GripVertical size={16} className="text-slate-400 shrink-0" />
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-xs font-mono tabular-nums text-slate-400">
                  {String(index + 1).padStart(2, '0')}
                </span>
                <span className="font-semibold text-sm text-slate-900 dark:text-slate-100 truncate">
                  {title}
                </span>
                <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  {category}
                </span>
              </div>
              {description && (
                <p className="text-xs text-slate-500 dark:text-slate-400 truncate mt-0.5">
                  {description}
                </p>
              )}
            </div>
          </div>

          <div
            onMouseDown={(e) => e.stopPropagation()}
            className="flex items-center gap-1 shrink-0"
          >
            {showSpanToggle && onToggleSpan && (
              <button
                type="button"
                onClick={() => onToggleSpan(widgetId)}
                title={spanMode === 'full' ? 'Switch to half width' : 'Expand to full width'}
                className="px-2 py-1 ui-radius-sm text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
              >
                {spanMode === 'full' ? 'Full width' : 'Half width'}
              </button>
            )}
            <button
              type="button"
              onClick={() => onMoveUp(widgetId)}
              disabled={index === 0}
              title="Move up"
              aria-label={`Move ${title} up`}
              className="p-1.5 ui-radius-sm text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-30 disabled:pointer-events-none transition-colors"
            >
              <ArrowUp size={14} />
            </button>
            <button
              type="button"
              onClick={() => onMoveDown(widgetId)}
              disabled={index === total - 1}
              title="Move down"
              aria-label={`Move ${title} down`}
              className="p-1.5 ui-radius-sm text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-30 disabled:pointer-events-none transition-colors"
            >
              <ArrowDown size={14} />
            </button>
            <button
              type="button"
              onClick={() => onHide(widgetId)}
              title="Hide widget"
              aria-label={`Hide ${title}`}
              className="p-1.5 ui-radius-sm text-slate-400 hover:text-red-500 hover:bg-red-500/10 transition-colors"
            >
              <EyeOff size={14} />
            </button>
          </div>
        </div>
      ) : showFrameHeader ? (
        <div className="space-y-1.5 h-full flex flex-col">
          <div
            onMouseDown={armDrag}
            onMouseUp={disarmDrag}
            title="Drag to reorder"
            className="flex items-center justify-between gap-3 px-3 py-1.5 ui-radius-sm bg-slate-100/80 dark:bg-slate-900/60 border border-slate-200/70 dark:border-slate-800/80 cursor-grab active:cursor-grabbing select-none transition-colors"
          >
            <div className="flex items-center gap-2 min-w-0">
              <GripVertical size={13} className="text-slate-400 shrink-0" />
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300 truncate">
                {title}
              </span>
              <span className="hidden sm:inline text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
              <span className="hidden sm:inline text-[11px] text-slate-500 dark:text-slate-400 truncate">
                {category}
              </span>
            </div>

            <div
              onMouseDown={(e) => e.stopPropagation()}
              className="flex items-center gap-0.5 shrink-0"
            >
              {showSpanToggle && onToggleSpan && (
                <button
                  type="button"
                  onClick={() => onToggleSpan(widgetId)}
                  title={spanMode === 'full' ? 'Use half-width column' : 'Expand to full row width'}
                  aria-label={`Toggle width for ${title}`}
                  className="hidden xl:inline-flex items-center gap-1 px-2 py-1 ui-radius-sm text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-200/60 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                >
                  {spanMode === 'full' ? <Columns2 size={12} /> : <Maximize2 size={12} />}
                  <span>{spanMode === 'full' ? 'Half' : 'Full'}</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => onMoveUp(widgetId)}
                disabled={index === 0}
                title="Move up"
                aria-label={`Move ${title} up`}
                className="p-1 ui-radius-sm text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-200/60 dark:hover:bg-slate-800 disabled:opacity-30 disabled:pointer-events-none transition-colors"
              >
                <ArrowUp size={12} />
              </button>
              <button
                type="button"
                onClick={() => onMoveDown(widgetId)}
                disabled={index === total - 1}
                title="Move down"
                aria-label={`Move ${title} down`}
                className="p-1 ui-radius-sm text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-200/60 dark:hover:bg-slate-800 disabled:opacity-30 disabled:pointer-events-none transition-colors"
              >
                <ArrowDown size={12} />
              </button>
              <button
                type="button"
                onClick={() => onHide(widgetId)}
                title="Hide widget"
                aria-label={`Hide ${title}`}
                className="p-1 ui-radius-sm text-slate-400 hover:text-red-500 hover:bg-red-500/10 transition-colors"
              >
                <EyeOff size={12} />
              </button>
            </div>
          </div>

          <div className="flex-1 min-w-0">{children}</div>
        </div>
      ) : (
        /* Pure Minimalist Mode: No redundant double header above widgets; whisper-quiet hover actions */
        <div className="relative h-full">
          <div
            onMouseDown={armDrag}
            onMouseUp={disarmDrag}
            className="opacity-0 group-hover/frame:opacity-100 focus-within:opacity-100 transition-opacity duration-150 absolute top-2.5 right-2.5 z-20 flex items-center gap-0.5 px-1.5 py-1 ui-radius-sm bg-white/95 dark:bg-[#11161f]/95 border border-slate-200/90 dark:border-slate-700/80 shadow-sm backdrop-blur-xs"
          >
            <span
              title={`Drag ${title} to reorder`}
              className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-grab active:cursor-grabbing"
            >
              <GripVertical size={12} />
            </span>
            {showSpanToggle && onToggleSpan && (
              <button
                type="button"
                onClick={() => onToggleSpan(widgetId)}
                title={spanMode === 'full' ? 'Switch to half width' : 'Switch to full width'}
                aria-label={`Resize ${title}`}
                className="hidden xl:inline-flex p-1 ui-radius-sm text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors"
              >
                {spanMode === 'full' ? <Columns2 size={12} /> : <Maximize2 size={12} />}
              </button>
            )}
            <button
              type="button"
              onClick={() => onHide(widgetId)}
              title={`Hide ${title}`}
              aria-label={`Hide ${title}`}
              className="p-1 ui-radius-sm text-slate-400 hover:text-red-500 transition-colors"
            >
              <EyeOff size={12} />
            </button>
          </div>
          <div className="min-w-0">{children}</div>
        </div>
      )}

      {dropPosition === 'after' && (
        <div
          aria-hidden="true"
          className="absolute -bottom-2.5 left-2 right-2 h-0.5 rounded-full bg-blue-500 z-30 pointer-events-none"
        />
      )}
    </div>
  );
}
