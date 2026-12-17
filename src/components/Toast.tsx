import React, { createContext, useContext, useState, useCallback } from 'react';
import { CheckCircle2, AlertCircle, AlertTriangle, Info, X, ArrowRight } from 'lucide-react';
import { clsx } from 'clsx';

export type ToastType = 'success' | 'error' | 'info' | 'warning';

export interface ToastOptions {
  title?: string;
  durationMs?: number;
  actionLabel?: string;
  onAction?: () => void;
}

export interface ToastMessage {
  id: string;
  message: string;
  type: ToastType;
  title?: string;
  actionLabel?: string;
  onAction?: () => void;
}

interface ToastContextType {
  showToast: (message: string, type?: ToastType, options?: ToastOptions) => void;
  addToast: (message: string, type?: ToastType, options?: ToastOptions) => void;
}

const ToastContext = createContext<ToastContextType | undefined>(undefined);

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const removeToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const showToast = useCallback(
    (message: string, type: ToastType = 'success', options?: ToastOptions) => {
      const id = `${Date.now().toString(36)}-${Math.random().toString(36).substring(2, 8)}`;
      const durationMs = options?.durationMs ?? (type === 'error' || type === 'warning' ? 6500 : 4500);

      setToasts((prev) => [
        ...prev.slice(-4),
        {
          id,
          message,
          type,
          title: options?.title,
          actionLabel: options?.actionLabel,
          onAction: options?.onAction,
        },
      ]);

      setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, durationMs);
    },
    []
  );

  return (
    <ToastContext.Provider value={{ showToast, addToast: showToast }}>
      {children}
      <div
        role="region"
        aria-label="System notifications"
        aria-live="polite"
        className="fixed bottom-6 right-6 z-50 flex flex-col gap-3 max-w-sm w-full pointer-events-none"
      >
        {toasts.map((toast) => (
          <div
            key={toast.id}
            role="status"
            data-toast-type={toast.type}
            className={clsx(
              "pointer-events-auto flex items-start justify-between gap-3 px-4 py-3.5 rounded-2xl shadow-2xl border backdrop-blur-md transition-all duration-300 animate-in slide-in-from-bottom-5",
              toast.type === 'success' && "bg-emerald-950/95 border-emerald-500/35 text-emerald-100",
              toast.type === 'error' && "bg-red-950/95 border-red-500/45 text-red-100",
              toast.type === 'warning' && "bg-orange-950/95 border-orange-500/45 text-orange-100",
              toast.type === 'info' && "bg-zinc-900/95 border-zinc-700 text-zinc-100"
            )}
          >
            <div className="flex items-start gap-3 min-w-0 flex-1">
              {toast.type === 'success' && <CheckCircle2 className="text-emerald-400 shrink-0 mt-0.5" size={20} />}
              {toast.type === 'error' && <AlertCircle className="text-red-400 shrink-0 mt-0.5" size={20} />}
              {toast.type === 'warning' && <AlertTriangle className="text-orange-400 shrink-0 mt-0.5" size={20} />}
              {toast.type === 'info' && <Info className="text-blue-400 shrink-0 mt-0.5" size={20} />}
              <div className="min-w-0 flex-1 space-y-1">
                {toast.title && (
                  <div className="text-[11px] font-bold uppercase tracking-wider opacity-95">
                    {toast.title}
                  </div>
                )}
                <p className="text-xs sm:text-sm font-medium leading-snug break-words">{toast.message}</p>
                {toast.actionLabel && toast.onAction && (
                  <button
                    type="button"
                    onClick={() => {
                      toast.onAction?.();
                      removeToast(toast.id);
                    }}
                    className="mt-1 inline-flex items-center gap-1 text-[11px] font-bold underline underline-offset-2 opacity-90 hover:opacity-100"
                  >
                    {toast.actionLabel} <ArrowRight size={12} />
                  </button>
                )}
              </div>
            </div>
            <button
              type="button"
              onClick={() => removeToast(toast.id)}
              aria-label="Dismiss notification"
              className="p-1 text-zinc-400 hover:text-white rounded-lg transition-colors shrink-0"
            >
              <X size={16} />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  const context = useContext(ToastContext);
  if (!context) {
    throw new Error('useToast must be used within a ToastProvider');
  }
  return context;
}
