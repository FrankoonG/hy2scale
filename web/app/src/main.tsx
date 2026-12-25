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
import { ToastProvider, ConfirmProvider, setImperativeToast, useToast, UiLabelsProvider } from '@hy2scale/ui';
import { useTranslation } from 'react-i18next';
import '@hy2scale/ui/css';
import '@/styles/index.css';
import '@/styles/portal.css';
import { setTokenGetter } from '@/api/client';
import { getToken } from '@/hooks/useAuth';
import '@/i18n';
import App from './App';
import CustomerPortal from '@/pages/CustomerPortal';

// Wire up token getter for API client
setTokenGetter(getToken);

if ((window as any).__PORTAL_MODE__) {
  const base = ((window as any).__BASE__ || '').replace(/\/+$/, '');
  const manifest = document.createElement('link');
  manifest.rel = 'manifest';
  manifest.href = `${base}/portal-manifest.json`;
  document.head.appendChild(manifest);
  const themeColor = document.createElement('meta');
  themeColor.name = 'theme-color';
  themeColor.content = '#101827';
  document.head.appendChild(themeColor);

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register(`${base}/portal-sw.js`, { scope: `${base}/` })
      .catch((error: unknown) => console.error('Could not register the customer portal service worker:', error));
  }
}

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
        <ToastProvider>
          <ConfirmProvider>
            <ToastBridge />
            <UiLabels>
              {(window as any).__PORTAL_MODE__ ? <CustomerPortal /> : <App />}
            </UiLabels>
          </ConfirmProvider>
        </ToastProvider>
      </BrowserRouter>
    </QueryClientProvider>
  </React.StrictMode>,
);
