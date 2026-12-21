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
      className={`relative rounded-xl transition-all duration-150 ${
        !isCompactReorder && showSpanToggle
          ? spanMode === 'half'
            ? 'xl:col-span-6'
            : 'xl:col-span-12'
          : 'xl:col-span-12'
      } ${
        isDragging
          ? 'opacity-45 scale-[0.99] ring-2 ring-emerald-500/70'
          : dropPosition
          ? 'ring-2 ring-emerald-500/50'
          : ''
      }`}
    >
      {dropPosition === 'before' && (
        <div
          aria-hidden="true"
          className="absolute -top-3 left-2 right-2 h-0.5 rounded-full bg-emerald-500 z-30 pointer-events-none"
        />
      )}

      {isCompactReorder ? (
        <div
          onMouseDown={armDrag}
          className="group bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 hover:border-emerald-500/50 rounded-xl p-4 flex items-center justify-between gap-4 cursor-grab active:cursor-grabbing"
        >
          <div className="flex items-center gap-3 min-w-0">
            <div className="p-2 rounded-lg bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 shrink-0">
              <GripVertical size={17} />
            </div>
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
                className="px-2 py-1 rounded-md text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
              >
                {spanMode === 'full' ? 'Full' : 'Half'}
              </button>
            )}
            <button
              type="button"
              onClick={() => onMoveUp(widgetId)}
              disabled={index === 0}
              title="Move widget up"
              aria-label={`Move ${title} up`}
              className="p-1.5 rounded-lg text-slate-400 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-30 disabled:pointer-events-none transition-colors"
            >
              <ArrowUp size={15} />
            </button>
            <button
              type="button"
              onClick={() => onMoveDown(widgetId)}
              disabled={index === total - 1}
              title="Move widget down"
              aria-label={`Move ${title} down`}
              className="p-1.5 rounded-lg text-slate-400 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-30 disabled:pointer-events-none transition-colors"
            >
              <ArrowDown size={15} />
            </button>
            <button
              type="button"
              onClick={() => onHide(widgetId)}
              title="Hide widget from dashboard"
              aria-label={`Hide ${title}`}
              className="p-1.5 rounded-lg text-slate-400 hover:text-red-500 hover:bg-red-500/10 transition-colors"
            >
              <EyeOff size={15} />
            </button>
          </div>
        </div>
      ) : (
        <div className="space-y-2 h-full flex flex-col">
          <div
            onMouseDown={armDrag}
            onMouseUp={disarmDrag}
            title="Drag to reorder dashboard widget"
            className="group/handle flex items-center justify-between gap-3 px-3.5 py-2 rounded-xl bg-white dark:bg-[#11161f] border border-slate-200/90 dark:border-slate-800/90 hover:border-emerald-500/40 cursor-grab active:cursor-grabbing select-none transition-colors"
          >
            <div className="flex items-center gap-2 min-w-0">
              <GripVertical
                size={14}
                className="text-slate-400 group-hover/handle:text-emerald-500 shrink-0 transition-colors"
              />
              <span className="text-[11px] font-mono tabular-nums text-slate-400 shrink-0">
                {String(index + 1).padStart(2, '0')}
              </span>
              <span className="text-xs font-semibold text-slate-800 dark:text-slate-200 truncate">
                {title}
              </span>
              <span className="hidden sm:inline text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
              <span className="hidden sm:inline text-xs text-slate-500 dark:text-slate-400 truncate">
                {category}
              </span>
            </div>

            <div
              onMouseDown={(e) => e.stopPropagation()}
              className="flex items-center gap-1 shrink-0"
            >
              {showSpanToggle && onToggleSpan && (
                <button
                  type="button"
                  onClick={() => onToggleSpan(widgetId)}
                  title={spanMode === 'full' ? 'Use half-width column' : 'Expand to full row width'}
                  aria-label={`Toggle width for ${title}`}
                  className="hidden xl:inline-flex items-center gap-1 px-2 py-1 rounded-md text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                >
                  {spanMode === 'full' ? <Columns2 size={12} /> : <Maximize2 size={12} />}
                  <span>{spanMode === 'full' ? 'Half' : 'Full'}</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => onMoveUp(widgetId)}
                disabled={index === 0}
                title="Move widget up"
                aria-label={`Move ${title} up`}
                className="p-1 rounded-md text-slate-400 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-30 disabled:pointer-events-none transition-colors"
              >
                <ArrowUp size={13} />
              </button>
              <button
                type="button"
                onClick={() => onMoveDown(widgetId)}
                disabled={index === total - 1}
                title="Move widget down"
                aria-label={`Move ${title} down`}
                className="p-1 rounded-md text-slate-400 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-30 disabled:pointer-events-none transition-colors"
              >
                <ArrowDown size={13} />
              </button>
              <button
                type="button"
                onClick={() => onHide(widgetId)}
                title="Hide widget from dashboard"
                aria-label={`Hide ${title}`}
                className="p-1 rounded-md text-slate-400 hover:text-red-500 hover:bg-red-500/10 transition-colors"
              >
                <EyeOff size={13} />
              </button>
            </div>
          </div>

          <div className="flex-1 min-w-0">{children}</div>
        </div>
      )}

      {dropPosition === 'after' && (
        <div
          aria-hidden="true"
          className="absolute -bottom-3 left-2 right-2 h-0.5 rounded-full bg-emerald-500 z-30 pointer-events-none"
        />
      )}
    </div>
  );
}
