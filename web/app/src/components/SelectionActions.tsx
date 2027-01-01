import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { IconPower, IconPowerOff, IconTrash, type IconComponent } from '@hy2scale/ui';
import { BarButton } from '@/shell/BarButton';

interface BulkProps<T> {
  /** The selected rows. */
  selected: T[];
  /** Enable / Disable buttons; shown for rows in the other state. */
  isEnabled?: (row: T) => boolean;
  onToggle?: (enabled: boolean) => void;
  onDelete?: (from: HTMLElement) => void;
  /** Another name and icon for Delete. */
  deleteLabel?: string;
  deleteIcon?: IconComponent;
  /** Extra bulk buttons, between Disable and Delete. */
  children?: ReactNode;
}

/** What the selected rows have in common: enable, disable, …, delete. A row's own actions are at its end. */
export function BulkButtons<T>({ selected, isEnabled, onToggle, onDelete, deleteLabel, deleteIcon = IconTrash, children }: BulkProps<T>) {
  const { t } = useTranslation();
  if (selected.length === 0) return null;
  const toggles = onToggle && isEnabled;
  return (
    <>
      {toggles && selected.some((r) => !isEnabled(r)) && <BarButton icon={IconPower} label={t('app.bulkEnable')} onClick={() => onToggle(true)} testId="bulk-enable" />}
      {toggles && selected.some((r) => isEnabled(r)) && <BarButton icon={IconPowerOff} label={t('app.bulkDisable')} onClick={() => onToggle(false)} testId="bulk-disable" />}
      {children}
      {onDelete && <BarButton icon={deleteIcon} label={deleteLabel ?? t('app.bulkDelete')} danger onClick={(e) => onDelete(e.currentTarget)} testId="bulk-delete" />}
    </>
  );
}

/** Rows of `rows` whose key is in `keys`, in selection order. */
export function pickSelected<T>(rows: T[], keys: Set<string>, keyOf: (r: T) => string): T[] {
  const byKey = new Map(rows.map((r) => [keyOf(r), r]));
  return [...keys].map((k) => byKey.get(k)).filter((r): r is T => r !== undefined);
}
