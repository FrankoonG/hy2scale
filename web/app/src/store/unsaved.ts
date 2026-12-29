import { useCallback, useContext, useId, useLayoutEffect, useRef } from 'react';
import { UNSAFE_NavigationContext as NavigationContext } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useConfirm } from '@hy2scale/ui';

// Forms on the pages themselves with edits not saved yet (a dialog covers
// the controls that would leave it).
const held = new Set<string>();

/** Tells the frame that this form has edits not saved yet. */
export function useUnsaved(dirty: boolean) {
  const id = useId();
  useLayoutEffect(() => {
    if (!dirty) return;
    held.add(id);
    return () => { held.delete(id); };
  }, [dirty, id]);
}

/** Asks before edits not saved yet are dropped; true: go on. */
export function useLeave() {
  const { t } = useTranslation();
  const confirm = useConfirm();
  return useCallback(async () => held.size === 0 || confirm({
    title: t('rules.graph.discard'), message: t('rules.graph.discardConfirm'),
    confirmText: t('rules.graph.discard'), cancelText: t('app.cancel'), danger: true,
  }), [t, confirm]);
}

const historyIdx = () => (window.history.state as { idx?: number } | null)?.idx ?? 0;

/**
 * Leaving a page with such edits asks first: a link or menu, the browser's
 * back and forward, and (in the browser's own words) a reload or closing
 * the tab. Going to the sign-in page is never held up. Mounted once,
 * inside the router.
 */
export function LeaveGuard() {
  const { navigator } = useContext(NavigationContext);
  const leave = useLeave();
  const ask = useRef(leave);
  ask.current = leave;
  useLayoutEffect(() => {
    let idx = historyIdx();
    const { push, replace } = navigator;
    const guarded = (go: typeof push): typeof push => (to, state, opts) => {
      const path = typeof to === 'string' ? to.split(/[?#]/)[0] : to.pathname;
      const run = () => { go.call(navigator, to, state, opts); idx = historyIdx(); };
      if (!held.size || !path || path === window.location.pathname || path.endsWith('/login')) { run(); return; }
      void ask.current().then((ok) => { if (ok) run(); });
    };
    navigator.push = guarded(push);
    navigator.replace = guarded(replace);

    // Back and forward have happened by the time they are told: return to
    // the page, ask, and only then go. This listener is ahead of the router's.
    let skip = 0;
    const onPop = (e: PopStateEvent) => {
      const by = historyIdx() - idx;
      if (skip) { // our own return to the page
        skip--;
        e.stopImmediatePropagation();
        return;
      }
      if (!held.size || !by) { idx = historyIdx(); return; }
      e.stopImmediatePropagation();
      skip++;
      window.history.go(-by);
      void ask.current().then((ok) => {
        if (!ok) return;
        held.clear();
        window.history.go(by);
      });
    };
    const onUnload = (e: BeforeUnloadEvent) => { if (held.size) e.preventDefault(); };
    window.addEventListener('popstate', onPop, true);
    window.addEventListener('beforeunload', onUnload);
    return () => {
      navigator.push = push;
      navigator.replace = replace;
      window.removeEventListener('popstate', onPop, true);
      window.removeEventListener('beforeunload', onUnload);
    };
  }, [navigator]);
  return null;
}
