// Imported first so its side effect (consume any `#tok=…` URL fragment
// handed to a fresh tab by RemoteConnectModal) runs BEFORE the auth
// store module body, which reads sessionStorage synchronously inside
// its create() call.
import './bootstrap/handoff';
// Theme before the first React render (index.html already set it pre-paint).
import './theme';
import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import { QueryClientProvider } from '@tanstack/react-query';
import { queryClient } from './queryClient';
import { ToastProvider, ConfirmProvider, setImperativeToast, useToast, TitleTips, UiLabelsProvider } from '@hy2scale/ui';
import { useTranslation } from 'react-i18next';
import '@hy2scale/ui/css';
import '@/styles/index.css';
import { setTokenGetter } from '@/api/client';
import { getToken } from '@/hooks/useAuth';
import '@/i18n';
import { LeaveGuard } from '@/store/unsaved';
import App from './App';

// Wire up token getter for API client
setTokenGetter(getToken);

// Long-lived tabs: poll /api/build-id and reload if the server has been
// rebuilt/redeployed since the bundle currently running was served. The
// loaded build-id is injected into index.html by the server as
// window.__BUILD_ID__; a mismatch means our cached JS is stale.
(() => {
  const loaded = (window as any).__BUILD_ID__ as string | undefined;
  if (!loaded) return;
  const base = (window as any).__BASE__ || '';
  let reloading = false;
  const check = async () => {
    if (reloading) return;
    try {
      const r = await fetch(base + '/api/build-id', { cache: 'no-store' });
      if (!r.ok) return;
      const data = await r.json();
      if (data?.build_id && data.build_id !== loaded) {
        reloading = true;
        // Hard-reload with the root path so the browser fetches a fresh
        // index.html and follows it to the new bundle hash. Small delay
        // so any in-flight user action (mid-drag, PUT) can complete.
        setTimeout(() => window.location.reload(), 300);
      }
    } catch { /* network blip; next tick retries */ }
  };
  // First check after 10 s so initial mount isn't racing anything else,
  // then every 60 s.
  setTimeout(check, 10_000);
  setInterval(check, 60_000);
  // Also check when the tab regains focus — the common case after the
  // user comes back from switching apps while we deployed.
  window.addEventListener('focus', check);
})();

// Translated words for framework components (tables, controls, dialogs)
function UiLabels({ children }: { children: React.ReactNode }) {
  const { t, i18n } = useTranslation();
  const labels = React.useMemo(() => ({
    columns: t('table.columns'),
    reset: t('table.reset'),
    perPage: t('table.perPage'),
    total: (n: number) => t('table.total', { n }),
    prev: t('table.prev'),
    next: t('table.next'),
    generate: t('app.generate'),
    showPassword: t('app.showPassword'),
    hidePassword: t('app.hidePassword'),
    clear: t('app.clear'),
    menu: t('app.menu'),
    confirm: t('app.confirm'),
    cancel: t('app.cancel'),
    replaceFile: t('app.replaceFile'),
    search: t('app.search'),
    noResults: t('app.noResults'),
    moreActions: t('app.moreActions'),
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }), [i18n.language]);
  return <UiLabelsProvider labels={labels}>{children}</UiLabelsProvider>;
}

// Bridge imperative toast from inside React tree
function ToastBridge() {
  const toast = useToast();
  React.useEffect(() => { setImperativeToast(toast); }, [toast]);
  return null;
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <QueryClientProvider client={queryClient}>
      <BrowserRouter basename={(window as any).__BASE__ || ''}>
        <UiLabels>
          <ToastProvider>
            <ConfirmProvider>
              <ToastBridge />
              <TitleTips />
              <LeaveGuard />
              <App />
            </ConfirmProvider>
          </ToastProvider>
        </UiLabels>
      </BrowserRouter>
    </QueryClientProvider>
  </React.StrictMode>,
);
