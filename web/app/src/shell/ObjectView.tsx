import { useCallback, useRef, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { InlineDialogs, useConfirm } from '@hy2scale/ui';
import { useContentBar } from '@/store/layout';

/**
 * An object's dialog shown in the content instead of over it: its buttons
 * go to the content bar. Dialogs opened from it are ordinary dialogs.
 */
export function ObjectView({ children }: { children: ReactNode }) {
  const footer = useContentBar((x) => x.el);
  return <div className="object-view" data-testid="object-view"><InlineDialogs footer={footer}>{children}</InlineDialogs></div>;
}

/**
 * Which object a page's directory shows (null: the list of all). `guard`
 * asks before edits not yet saved are dropped; `edited` is told by the
 * editor whether there are any. `turn` changes with every opening, so the
 * editor starts again from what the node has.
 */
export function useShownObject<T>() {
  const { t } = useTranslation();
  const confirm = useConfirm();
  const [state, setState] = useState<{ shown: T | null; turn: number }>({ shown: null, turn: 0 });
  const dirty = useRef(false);
  const edited = useCallback((on: boolean) => { dirty.current = on; }, []);
  const guard = async () => {
    if (!dirty.current) return true;
    const ok = await confirm({ title: t('rules.graph.discard'), message: t('rules.graph.discardConfirm'), confirmText: t('rules.graph.discard'), cancelText: t('app.cancel'), danger: true });
    if (ok) dirty.current = false;
    return ok;
  };
  const set = (shown: T | null) => { dirty.current = false; setState((p) => ({ shown, turn: p.turn + 1 })); };
  const show = async (o: T | null) => { if (await guard()) set(o); };
  return { shown: state.shown, turn: state.turn, show, set, guard, edited };
}
