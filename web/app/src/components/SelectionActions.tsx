import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Button, IconPower, IconTrash } from '@hy2scale/ui';

interface BulkProps<T> {
  /** The selected rows. */
  selected: T[];
  /** Enable / Disable buttons; shown for rows in the other state. */
  isEnabled?: (row: T) => boolean;
  onToggle?: (enabled: boolean) => void;
  onDelete?: (from: HTMLElement) => void;
  /** Overrides the Delete button's text. */
  deleteLabel?: string;
  /** Extra bulk buttons, between Disable and Delete. */
  children?: ReactNode;
}

/** What the selected rows have in common: enable, disable, …, delete. A row's own actions are at its end. */
export function BulkButtons<T>({ selected, isEnabled, onToggle, onDelete, deleteLabel, children }: BulkProps<T>) {
  const { t } = useTranslation();
  if (selected.length === 0) return null;
  const toggles = onToggle && isEnabled;
  const power = <IconPower size={14} />;
  return (
    <>
      {toggles && selected.some((r) => !isEnabled(r)) && <Button size="sm" icon={power} onClick={() => onToggle(true)} data-testid="bulk-enable">{t('app.bulkEnable')}</Button>}
      {toggles && selected.some((r) => isEnabled(r)) && <Button size="sm" icon={power} onClick={() => onToggle(false)} data-testid="bulk-disable">{t('app.bulkDisable')}</Button>}
      {children}
      {onDelete && <Button size="sm" variant="danger" icon={<IconTrash size={14} />} onClick={(e) => onDelete(e.currentTarget)} data-testid="bulk-delete">{deleteLabel ?? t('app.bulkDelete')}</Button>}
    </>
  );
}

/** Rows of `rows` whose key is in `keys`, in selection order. */
export function pickSelected<T>(rows: T[], keys: Set<string>, keyOf: (r: T) => string): T[] {
  const byKey = new Map(rows.map((r) => [keyOf(r), r]));
  return [...keys].map((k) => byKey.get(k)).filter((r): r is T => r !== undefined);
}
