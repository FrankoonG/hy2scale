import type { ReactNode } from 'react';
import ResponsiveActions from '@/components/ResponsiveActions';
import { ContentActions } from './ContentActions';

/**
 * The actions of the selected rows, in the content bar; nothing there
 * while none is selected. Folds into one menu where the bar has no room.
 */
export default function SelectionBar({ count, onClear, label, more, children }: {
  count: number; onClear: () => void; label?: string; more?: ReactNode; children?: ReactNode;
}) {
  if (count === 0 && !more) return null;
  return (
    <ContentActions>
      <ResponsiveActions selectedCount={count} onClearSelection={onClear} selectedLabel={label} more={more} narrowAt={1100}>
        {count > 0 && children}
      </ResponsiveActions>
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
