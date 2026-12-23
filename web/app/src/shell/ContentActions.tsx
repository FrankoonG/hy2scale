import type { ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useTranslation } from 'react-i18next';
import { Button } from '@hy2scale/ui';
import { useContentBar } from '@/store/layout';
import { useUnsaved } from '@/store/unsaved';

/**
 * The content's own actions (save what is shown, put it back, delete it),
 * at the right of the content bar. The bar gives the place; a page renders
 * its buttons into it, live.
 */
export function ContentActions({ children }: { children: ReactNode }) {
  const el = useContentBar((x) => x.el);
  return el ? createPortal(children, el) : null;
}

/** Revert and save for a form page: both off while nothing changed. */
export function SaveActions({ dirty, saving, onSave, onRevert, disabled, saveLabel, testId }: {
  dirty: boolean; saving: boolean; onSave: () => void; onRevert?: () => void;
  /** no saving at all here (a feature this node lacks) */
  disabled?: boolean; saveLabel?: string; testId?: string;
}) {
  const { t } = useTranslation();
  useUnsaved(dirty);
  return (
    <ContentActions><div className="con-save">
      {onRevert && <Button size="sm" onClick={onRevert} disabled={!dirty || saving} data-testid="content-revert">{t('app.revert')}</Button>}
      <Button size="sm" variant="primary" onClick={onSave} loading={saving} disabled={!dirty || disabled} data-testid={testId ?? 'content-save'}>
        {saveLabel ?? t('app.save')}
      </Button>
    </div></ContentActions>
  );
}
