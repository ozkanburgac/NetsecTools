import React, { useRef } from 'react';
import { GripVertical, ArrowUp, ArrowDown, EyeOff } from 'lucide-react';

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
      className={`relative rounded-2xl transition-all duration-150 ${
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
          className="absolute -top-3.5 left-2 right-2 h-1 rounded-full bg-emerald-500 shadow-[0_0_12px_rgba(16,185,129,0.75)] z-30 pointer-events-none"
        />
      )}

      {isCompactReorder ? (
        <div
          onMouseDown={armDrag}
          className="group bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 hover:border-emerald-500/60 rounded-2xl p-4 flex items-center justify-between gap-4 cursor-grab active:cursor-grabbing shadow-sm"
        >
          <div className="flex items-center gap-3 min-w-0">
            <div className="p-2 rounded-xl bg-emerald-500/10 text-emerald-500 shrink-0">
              <GripVertical size={18} />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-[10px] font-mono font-bold px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-500">
                  #{index + 1}
                </span>
                <span className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 truncate">
                  {title}
                </span>
                <span className="text-[10px] font-semibold uppercase tracking-wider px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-500 dark:text-zinc-400">
                  {category}
                </span>
              </div>
              {description && (
                <p className="text-xs text-zinc-500 dark:text-zinc-400 truncate mt-0.5">
                  {description}
                </p>
              )}
            </div>
          </div>

          <div
            onMouseDown={(e) => e.stopPropagation()}
            className="flex items-center gap-1 shrink-0"
          >
            <button
              type="button"
              onClick={() => onMoveUp(widgetId)}
              disabled={index === 0}
              title="Move widget up"
              aria-label={`Move ${title} up`}
              className="p-1.5 rounded-lg text-zinc-400 hover:text-emerald-500 hover:bg-zinc-100 dark:hover:bg-zinc-800 disabled:opacity-30 disabled:pointer-events-none transition-colors"
            >
              <ArrowUp size={15} />
            </button>
            <button
              type="button"
              onClick={() => onMoveDown(widgetId)}
              disabled={index === total - 1}
              title="Move widget down"
              aria-label={`Move ${title} down`}
              className="p-1.5 rounded-lg text-zinc-400 hover:text-emerald-500 hover:bg-zinc-100 dark:hover:bg-zinc-800 disabled:opacity-30 disabled:pointer-events-none transition-colors"
            >
              <ArrowDown size={15} />
            </button>
            <button
              type="button"
              onClick={() => onHide(widgetId)}
              title="Hide widget from dashboard"
              aria-label={`Hide ${title}`}
              className="p-1.5 rounded-lg text-zinc-400 hover:text-red-500 hover:bg-red-500/10 transition-colors"
            >
              <EyeOff size={15} />
            </button>
          </div>
        </div>
      ) : (
        <div className="space-y-2">
          <div
            onMouseDown={armDrag}
            onMouseUp={disarmDrag}
            title="Drag to reorder dashboard widget"
            className="group/handle flex items-center justify-between gap-3 px-3.5 py-2 rounded-xl bg-white/80 dark:bg-zinc-900/80 border border-zinc-200 dark:border-zinc-800/90 hover:border-emerald-500/40 cursor-grab active:cursor-grabbing select-none transition-colors"
          >
            <div className="flex items-center gap-2.5 min-w-0">
              <GripVertical
                size={15}
                className="text-zinc-400 group-hover/handle:text-emerald-500 shrink-0 transition-colors"
              />
              <span className="text-[10px] font-mono font-bold px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-500 shrink-0">
                #{index + 1}
              </span>
              <span className="text-xs font-semibold text-zinc-700 dark:text-zinc-200 truncate">
                {title}
              </span>
              <span className="hidden sm:inline-block text-[10px] font-medium px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-500 dark:text-zinc-400 shrink-0">
                {category}
              </span>
              <span className="hidden md:inline-block text-[10px] text-zinc-400 opacity-0 group-hover/handle:opacity-100 transition-opacity">
                Drag handle to reorder
              </span>
            </div>

            <div
              onMouseDown={(e) => e.stopPropagation()}
              className="flex items-center gap-1 shrink-0"
            >
              <button
                type="button"
                onClick={() => onMoveUp(widgetId)}
                disabled={index === 0}
                title="Move widget up"
                aria-label={`Move ${title} up`}
                className="p-1 rounded-md text-zinc-400 hover:text-emerald-500 hover:bg-zinc-100 dark:hover:bg-zinc-800 disabled:opacity-30 disabled:pointer-events-none transition-colors"
              >
                <ArrowUp size={13} />
              </button>
              <button
                type="button"
                onClick={() => onMoveDown(widgetId)}
                disabled={index === total - 1}
                title="Move widget down"
                aria-label={`Move ${title} down`}
                className="p-1 rounded-md text-zinc-400 hover:text-emerald-500 hover:bg-zinc-100 dark:hover:bg-zinc-800 disabled:opacity-30 disabled:pointer-events-none transition-colors"
              >
                <ArrowDown size={13} />
              </button>
              <button
                type="button"
                onClick={() => onHide(widgetId)}
                title="Hide widget from dashboard"
                aria-label={`Hide ${title}`}
                className="p-1 rounded-md text-zinc-400 hover:text-red-500 hover:bg-red-500/10 transition-colors"
              >
                <EyeOff size={13} />
              </button>
            </div>
          </div>

          <div>{children}</div>
        </div>
      )}

      {dropPosition === 'after' && (
        <div
          aria-hidden="true"
          className="absolute -bottom-3.5 left-2 right-2 h-1 rounded-full bg-emerald-500 shadow-[0_0_12px_rgba(16,185,129,0.75)] z-30 pointer-events-none"
        />
      )}
    </div>
  );
}
