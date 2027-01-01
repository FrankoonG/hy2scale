import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { HoverCard, HoverTip, IconSlidersHorizontal, IconX } from '@hy2scale/ui';
import { ContentActions } from './ContentActions';

/**
 * How many rows are selected (press to clear) and their actions, in the
 * content bar; nothing there while none is selected.
 */
export default function SelectionBar({ count, onClear, more, children }: {
  count: number; onClear: () => void;
  /** view options, behind a button of their own */
  more?: ReactNode; children?: ReactNode;
}) {
  const { t } = useTranslation();
  if (count === 0 && !more) return null;
  return (
    <ContentActions>
      {count > 0 && (
        <div className="con-selected">
          <HoverTip label={`${t('app.selected', { count })} · ${t('app.clearSelection')}`}>
            <button type="button" className="con-count" onClick={onClear} aria-label={t('app.clearSelection')} data-testid="selection-count">
              <span>{count}</span><IconX size={12} strokeWidth={2.5} />
            </button>
          </HoverTip>
          {children}
        </div>
      )}
      {more && (
        <HoverCard menu className="con-menu" content={more}>
          <button type="button" className="con-icon" aria-label={t('app.viewOptions')} data-testid="actions-more"><IconSlidersHorizontal size={16} /></button>
        </HoverCard>
      )}
    </ContentActions>
  );
}

/** Picks one row of a list from the page's directory, and brings it into view. */
export function pickRow(selection: { selectKeys: (keys: string[]) => void }, key: string) {
  selection.selectKeys([key]);
  requestAnimationFrame(() => {
    document.querySelector(`tr[data-row-key="${CSS.escape(key)}"]`)?.scrollIntoView({ block: 'nearest' });
  });
}