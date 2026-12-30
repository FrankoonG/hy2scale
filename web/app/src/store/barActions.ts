import { useEffect, useRef, type MouseEvent, type ReactNode } from 'react';
import { create } from 'zustand';

/**
 * A page's own actions (add, import, export, switch the view): the first
 * section of its directory, a button each; in the content bar while the
 * directory is hidden or the page has none, and always for a sub-page
 * (`sub`), so that the list of sub-pages stays where it is. Actions on what is shown or
 * selected go to <ContentActions>.
 */
export interface BarAction {
  key: string;
  icon: ReactNode;
  label: string;
  onClick: (e: MouseEvent<HTMLElement>) => void;
  /** shown pressed */
  active?: boolean;
  danger?: boolean;
  disabled?: boolean;
  /** always shown, at the right end (a view switch): never folded into "more" */
  pin?: boolean;
  /** shown on hover, beside the action */
  hover?: ReactNode;
  /** a sub-page's main action: with its label in the content bar */
  wide?: boolean;
  testId?: string;
}

interface Registered extends BarAction { id: string }

interface State {
  owner: string | null;
  actions: Registered[];
  /** of a sub-page: in the content bar, not in the directory */
  sub: boolean;
  set: (owner: string, actions: Registered[], sub: boolean) => void;
  clear: (owner: string) => void;
}

export const useBarActions = create<State>((set, get) => ({
  owner: null,
  actions: [],
  sub: false,
  set: (owner, actions, sub) => set({ owner, actions, sub }),
  clear: (owner) => { if (get().owner === owner) set({ owner: null, actions: [], sub: false }); },
}));

let seq = 0;

/**
 * Registers the page's actions while it is shown. The bar is told again
 * only when an action appears, goes or changes its look; the handlers are
 * always the page's latest.
 */
export function usePageActions(page: string, actions: (BarAction | false | null | undefined)[], sub = false) {
  const list = actions.filter(Boolean) as BarAction[];
  const latest = useRef(new Map<string, BarAction>());
  latest.current = new Map(list.map((a) => [a.key, a]));
  const owner = useRef('');
  if (!owner.current) owner.current = `${page}#${++seq}`;
  const sig = list.map((a) => [a.key, a.label, a.active, a.danger, a.disabled, a.pin].join('|')).join(';');
  useEffect(() => {
    const id = owner.current;
    useBarActions.getState().set(id, list.map((a) => ({
      ...a,
      id: `${id}:${a.key}`,
      label: a.label.replace(/^\+\s*/, ''),
      onClick: (e) => latest.current.get(a.key)?.onClick(e),
    })), sub);
  }, [sig]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    const id = owner.current;
    return () => useBarActions.getState().clear(id);
  }, []);
}

/** A disabled action that explains itself on hover still gets the pointer (a disabled button does not). */
export const offProps = (a: Pick<BarAction, 'disabled' | 'hover'>) => (
  a.hover ? { 'aria-disabled': a.disabled || undefined } : { disabled: a.disabled }
);
