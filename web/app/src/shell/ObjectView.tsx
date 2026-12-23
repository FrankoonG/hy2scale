import { useState, type ReactNode } from 'react';
import { InlineDialogs } from '@hy2scale/ui';
import { useContentBar } from '@/store/layout';
import { useLeave } from '@/store/unsaved';

/**
 * An object's dialog shown in the content instead of over it: its buttons
 * go to the content bar. Dialogs opened from it are ordinary dialogs.
 */
export function ObjectView({ children }: { children: ReactNode }) {
  const footer = useContentBar((x) => x.el);
  return <div className="object-view" data-testid="object-view"><InlineDialogs footer={footer}>{children}</InlineDialogs></div>;
}

/**
 * Which object a page's directory shows (null: the list of all). `show`
 * asks before edits not yet saved are dropped. `turn` changes with every
 * opening, so the editor starts again from what the node has.
 */
export function useShownObject<T>() {
  const leave = useLeave();
  const [state, setState] = useState<{ shown: T | null; turn: number }>({ shown: null, turn: 0 });
  const set = (shown: T | null) => setState((p) => ({ shown, turn: p.turn + 1 }));
  const show = async (o: T | null) => { if (await leave()) set(o); };
  return { shown: state.shown, turn: state.turn, show, set };
}
