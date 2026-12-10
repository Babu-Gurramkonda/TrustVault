import {
  createContext,
  ReactNode,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
} from "react";
import { CheckCircle2, X } from "lucide-react";

interface ToastItem {
  id: string;
  message: string;
  leaving: boolean;
}

interface ToastContextValue {
  showSuccess: (message: string) => void;
}

const TOAST_DURATION_MS = 2000;
const TOAST_EXIT_MS = 220;

const ToastContext = createContext<ToastContextValue | undefined>(undefined);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const timersRef = useRef<Map<string, { leave: number; remove: number }>>(new Map());

  const clearTimersForId = useCallback((id: string) => {
    const existing = timersRef.current.get(id);
    if (existing) {
      window.clearTimeout(existing.leave);
      window.clearTimeout(existing.remove);
      timersRef.current.delete(id);
    }
  }, []);

  const dismissToast = useCallback(
    (id: string) => {
      clearTimersForId(id);
      setToasts((prev) => prev.filter((item) => item.id !== id));
    },
    [clearTimersForId]
  );

  const scheduleRemoval = useCallback(
    (id: string) => {
      clearTimersForId(id);
      const leave = window.setTimeout(() => {
        setToasts((prev) =>
          prev.map((item) => (item.id === id ? { ...item, leaving: true } : item))
        );
      }, Math.max(0, TOAST_DURATION_MS - TOAST_EXIT_MS));
      const remove = window.setTimeout(() => {
        clearTimersForId(id);
        setToasts((prev) => prev.filter((item) => item.id !== id));
      }, TOAST_DURATION_MS);
      timersRef.current.set(id, { leave, remove });
    },
    [clearTimersForId]
  );

  const showSuccess = useCallback(
    (message: string) => {
      const normalized = message.trim();
      if (!normalized) return;

      const id = `success:${normalized}`;
      setToasts((prev) => {
        const existing = prev.find((item) => item.id === id);
        if (existing) {
          return prev.map((item) =>
            item.id === id ? { ...item, leaving: false } : item
          );
        }
        return [...prev, { id, message: normalized, leaving: false }];
      });
      scheduleRemoval(id);
    },
    [scheduleRemoval]
  );

  useEffect(() => {
    const timers = timersRef.current;
    return () => {
      timers.forEach((entry) => {
        window.clearTimeout(entry.leave);
        window.clearTimeout(entry.remove);
      });
      timers.clear();
    };
  }, []);

  return (
    <ToastContext.Provider value={{ showSuccess }}>
      {children}
      {toasts.length > 0 && (
        <div
          className="toast-viewport"
          role="region"
          aria-label="Notifications"
          aria-live="polite"
        >
          {toasts.map((toast) => (
            <div
              key={toast.id}
              className={`toast toast-success ${toast.leaving ? "toast-leaving" : ""}`}
              role="status"
            >
              <span className="toast-icon-wrap" aria-hidden="true">
                <CheckCircle2 size={18} className="toast-check-icon" />
              </span>
              <span className="toast-message">{toast.message}</span>
              <button
                type="button"
                className="toast-close"
                onClick={() => dismissToast(toast.id)}
                aria-label="Dismiss notification"
              >
                <X size={14} />
              </button>
            </div>
          ))}
        </div>
      )}
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    throw new Error("useToast must be used within ToastProvider");
  }
  return ctx;
}
