import type { MouseEvent, ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useTranslation } from 'react-i18next';
import { IconSave, IconUndo } from '@hy2scale/ui';
import { useContentBar } from '@/store/layout';
import { useUnsaved } from '@/store/unsaved';
import { BarButton } from './BarButton';

/**
 * The content's own actions (save what is shown, put it back, delete it),
 * at the right of the content bar. The bar gives the place; a page renders
 * its buttons into it, live.
 */
export function ContentActions({ children }: { children: ReactNode }) {
  const el = useContentBar((x) => x.el);
  // React hands a click here on to what renders it: a canvas would take it
  // for a click on its blank ground and drop the selection
  const stop = (e: MouseEvent) => e.stopPropagation();
  return el ? createPortal(<div className="con-own" onClick={stop} onDoubleClick={stop}>{children}</div>, el) : null;
}

/** Put back and save, always the last in the bar: off while nothing changed. */
export function SaveButtons({ dirty, saving, onSave, onRevert, disabled, testId, revertTestId }: {
  dirty: boolean; saving: boolean; 
  /** true: saved; false: refused, and it said why */
  onSave: () => Promise<boolean>; onRevert?: () => void;
  /** no saving at all here (a feature this node lacks) */
  disabled?: boolean; testId?: string; revertTestId?: string;
}) {
  const { t } = useTranslation();
  return (
    <div className="con-save">
      {onRevert && <BarButton icon={IconUndo} label={t('app.revert')} onClick={onRevert} disabled={!dirty || saving} testId={revertTestId ?? 'content-revert'} />}
      <BarButton icon={IconSave} label={t('app.save')} primary onClick={() => void onSave()} loading={saving} disabled={!dirty || disabled} testId={testId ?? 'content-save'} />
    </div>
  );
}

/** The same for a form page, which is then also asked about before it is left. */
export function SaveActions(props: Parameters<typeof SaveButtons>[0] & { onRevert: () => void }) {
  useUnsaved(props.dirty, { save: props.disabled ? undefined : props.onSave, revert: props.onRevert });
  return <ContentActions><SaveButtons {...props} /></ContentActions>;
}
