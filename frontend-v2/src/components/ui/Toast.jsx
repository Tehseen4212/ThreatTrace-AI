import React, { createContext, useContext, useState, useCallback } from 'react';
import { CheckCircle2, AlertCircle, Info, X, ExternalLink } from 'lucide-react';

const ToastContext = createContext(null);

export function ToastProvider({ children }) {
  const [toasts, setToasts] = useState([]);

  const addToast = useCallback(({ title, description, type = 'info', duration = 4000, action }) => {
    const id = Math.random().toString(36).substring(2, 9);
    setToasts((prev) => [...prev, { id, title, description, type, action }]);

    if (duration > 0) {
      setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, duration);
    }
  }, []);

  const removeToast = useCallback((id) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const toast = {
    success: (title, description, opts) => addToast({ title, description, type: 'success', ...opts }),
    error: (title, description, opts) => addToast({ title, description, type: 'error', ...opts }),
    info: (title, description, opts) => addToast({ title, description, type: 'info', ...opts }),
  };

  return (
    <ToastContext.Provider value={toast}>
      {children}
      {/* Toast viewport container (bottom-right) */}
      <div className="fixed bottom-5 right-5 z-50 flex flex-col gap-2.5 max-w-md w-full pointer-events-none p-4">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`pointer-events-auto flex items-start gap-3 p-4 rounded-xl border shadow-xl transition-all duration-300 transform translate-y-0 opacity-100 backdrop-blur-md ${
              t.type === 'success'
                ? 'bg-[#040D12]/95 border-[#4FBE8D]/40 text-white shadow-[#4FBE8D]/10'
                : t.type === 'error'
                ? 'bg-[#040D12]/95 border-[#F0616F]/40 text-white shadow-[#F0616F]/10'
                : 'bg-[#040D12]/95 border-[#5AA9E6]/40 text-white shadow-[#5AA9E6]/10'
            }`}
          >
            <div className="flex-shrink-0 mt-0.5">
              {t.type === 'success' && <CheckCircle2 className="w-5 h-5 text-[#4FBE8D]" />}
              {t.type === 'error' && <AlertCircle className="w-5 h-5 text-[#F0616F]" />}
              {t.type === 'info' && <Info className="w-5 h-5 text-[#5AA9E6]" />}
            </div>

            <div className="flex-1 min-w-0">
              {t.title && <h4 className="text-sm font-semibold text-white">{t.title}</h4>}
              {t.description && (
                <p className="text-xs text-[#93B1A6] mt-0.5 leading-relaxed">{t.description}</p>
              )}
              {t.action && (
                <div className="mt-2">
                  <button
                    onClick={() => {
                      t.action.onClick();
                      removeToast(t.id);
                    }}
                    className="inline-flex items-center gap-1 text-xs font-semibold text-[#5AA9E6] hover:underline"
                  >
                    {t.action.label}
                    <ExternalLink className="w-3 h-3" />
                  </button>
                </div>
              )}
            </div>

            <button
              onClick={() => removeToast(t.id)}
              className="flex-shrink-0 text-[#93B1A6] hover:text-white transition-colors p-1"
            >
              <X className="w-4 h-4" />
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
    // Fallback if rendered outside provider
    return {
      success: (msg) => console.log('Toast success:', msg),
      error: (msg) => console.error('Toast error:', msg),
      info: (msg) => console.info('Toast info:', msg),
    };
  }
  return context;
}
