import { useCallback, useEffect, useRef, useState } from 'react';

// Form state is seeded from server data exactly when the operator starts
// editing — never again because a query refetched. Polling (users list,
// 30 s traffic flush), reconnect refetches and other sections' saves all
// produce new data objects; re-seeding on those overwrote whatever had been
// typed but not saved yet.

/**
 * Dialogs: run `init` when the dialog opens, or when it is re-targeted to a
 * different record (`key` changes) while open.
 */
export function useDialogInit(open: boolean, key: unknown, init: () => void) {
  const prev = useRef<{ open: boolean; key: unknown }>({ open: false, key: undefined });
  const fn = useRef(init);
  fn.current = init;
  useEffect(() => {
    const p = prev.current;
    prev.current = { open, key };
    if (open && (!p.open || p.key !== key)) fn.current();
  }, [open, key]);
}

interface ServerQuery<T> {
  data: T | undefined;
  isFetchedAfterMount: boolean;
  isStale: boolean;
  dataUpdatedAt: number;
}

/**
 * Page forms: run `init` once, with the first snapshot fetched after mount, or
 * with the cached one while it is fresh (nothing is fetched then: a form left
 * and opened again at once). The returned `resync` re-seeds from the
 * next fetch — call it after this form's own successful save so server-side
 * normalisation shows up.
 */
export function useServerFormInit<T>(q: ServerQuery<T>, init: (data: T) => void) {
  const done = useRef(false);
  const resyncAfter = useRef(0);
  const fn = useRef(init);
  fn.current = init;
  const { data, dataUpdatedAt } = q;
  const current = q.isFetchedAfterMount || !q.isStale;
  useEffect(() => {
    if (data == null || !current) return;
    if (!done.current || (resyncAfter.current && dataUpdatedAt > resyncAfter.current)) {
      done.current = true;
      resyncAfter.current = 0;
      fn.current(data);
    }
  }, [data, current, dataUpdatedAt]);
  return useCallback(() => { resyncAfter.current = Date.now(); }, []);
}

/**
 * A page form saved as a whole: seeded like useServerFormInit, plus whether
 * `values` differ from what the form was last seeded with, and `revert`,
 * which seeds it again from that data.
 */
export function useServerForm<T>(q: ServerQuery<T>, init: (data: T) => void, values: unknown) {
  // counts the seedings; the values of the render that follows one are the base
  const [seeded, setSeeded] = useState(0);
  const data = useRef<T | undefined>(undefined);
  const seed = (d: T) => { data.current = d; init(d); setSeeded((n) => n + 1); };
  const resync = useServerFormInit(q, seed);
  const now = JSON.stringify(values);
  const base = useRef({ seeded: 0, values: now });
  if (base.current.seeded !== seeded) base.current = { seeded, values: now };
  const revert = () => { if (data.current !== undefined) seed(data.current); };
  return { resync, revert, dirty: seeded > 0 && now !== base.current.values };
}
