import { AlertCircle, CheckCircle2, Info, X } from 'lucide-react';

export interface ToastItem {
  id: string;
  variant: 'success' | 'error' | 'info';
  title: string;
  description?: string;
}

interface ToastContainerProps {
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
}

export function ToastContainer({ toasts, onDismiss }: ToastContainerProps) {
  if (toasts.length === 0) return null;

  return (
    <div
      aria-live="polite"
      className="fixed bottom-5 right-5 z-50 flex w-full max-w-sm flex-col gap-2 px-4 sm:px-0"
    >
      {toasts.map((toast) => {
        const Icon =
          toast.variant === 'success'
            ? CheckCircle2
            : toast.variant === 'error'
              ? AlertCircle
              : Info;
        const borderTone =
          toast.variant === 'success'
            ? 'border-emerald-500/40 bg-white dark:bg-[#161920]'
            : toast.variant === 'error'
              ? 'border-red-500/40 bg-white dark:bg-[#161920]'
              : 'border-blue-500/40 bg-white dark:bg-[#161920]';
        const iconTone =
          toast.variant === 'success'
            ? 'text-emerald-600 dark:text-emerald-400'
            : toast.variant === 'error'
              ? 'text-red-600 dark:text-red-400'
              : 'text-blue-600 dark:text-blue-400';

        return (
          <div
            key={toast.id}
            className={`flex items-start gap-2.5 rounded-lg border p-3.5 shadow-lg shadow-black/15 dark:shadow-black/50 ${borderTone}`}
          >
            <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${iconTone}`} />
            <div className="min-w-0 flex-1">
              <p className="text-xs font-semibold text-neutral-900 dark:text-white">{toast.title}</p>
              {toast.description && (
                <p className="mt-0.5 text-xs text-neutral-600 dark:text-neutral-300 leading-relaxed">
                  {toast.description}
                </p>
              )}
            </div>
            <button
              type="button"
              onClick={() => onDismiss(toast.id)}
              aria-label="Dismiss notification"
              className="rounded p-0.5 text-neutral-400 hover:bg-neutral-100 dark:hover:bg-[#222732] hover:text-neutral-900 dark:hover:text-white"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
