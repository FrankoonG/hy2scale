import { useRef, type ReactNode } from 'react';
import clsx from 'clsx';
import { Button, IconButton } from './Button';
import { HoverCard } from './HoverTip';
import { useUiLabels } from './UiLabels';
import { useMediaQuery } from '../hooks/useMediaQuery';
import { IconEllipsisVertical, type IconComponent } from '../icons';

/** Something that can be done to one object of a list. */
export interface RowAction {
  key: string;
  icon: IconComponent;
  /** Names a button on hover; the text of a menu row. */
  label: string;
  /** Gets the control pressed (a dialog opens from it). */
  onClick: (from: HTMLElement) => void;
  danger?: boolean;
  disabled?: boolean;
  /** Needs its words: always a row of the "more" menu, never a bare icon. */
  menu?: boolean;
  /** Default: act-<key>. */
  testId?: string;
}

type Given = (RowAction | false | null | undefined)[];

const SHOWN = 3;

/**
 * The actions at the end of a list row: at most three controls. Up to three
 * actions show as icons; past that the first two (list them most used
 * first) and a "more" menu with the rest. A narrow screen has room for one
 * control: the menu, or the action when it is the only one. `menuOnly`:
 * all of them in the menu, wherever it is.
 */
export function RowActions({ actions, className, menuOnly }: { actions: Given; className?: string; menuOnly?: boolean }) {
  const L = useUiLabels();
  const more = useRef<HTMLButtonElement>(null);
  const narrow = useMediaQuery('(max-width: 768px)');
  const shown = menuOnly ? 0 : narrow ? 1 : SHOWN;
  const all = actions.filter(Boolean) as RowAction[];
  const icons = all.filter((a) => !a.menu);
  const fits = icons.length === all.length && all.length <= shown;
  const inline = fits ? icons : icons.slice(0, Math.max(0, shown - 1));
  const rest = all.filter((a) => !inline.includes(a));
  if (all.length === 0) return null;
  return (
    // the row's own click is not for its actions, nor for their menu
    <div className={clsx('hy-row-actions', className)} onClick={(e) => e.stopPropagation()}>
      {inline.map((a) => (
        <IconButton key={a.key} icon={a.icon} label={a.label} iconSize={16} tone={a.danger ? 'danger' : 'default'} disabled={a.disabled}
          data-testid={a.testId ?? `act-${a.key}`} onClick={(e) => a.onClick(e.currentTarget)} />
      ))}
      {rest.length > 0 && (
        <HoverCard menu className="hy-row-menu" content={(close) => rest.map((a) => (
          <button key={a.key} type="button" role="menuitem" className={clsx('hy-dropdown-item', a.danger && 'danger')} disabled={a.disabled}
            data-testid={a.testId ?? `act-${a.key}`} onClick={() => { close(); if (more.current) a.onClick(more.current); }}>
            <a.icon /><span>{a.label}</span>
          </button>
        ))}>
          <IconButton ref={more} icon={IconEllipsisVertical} label={L.moreActions} title={undefined} iconSize={16} data-testid="row-more" />
        </HoverCard>
      )}
    </div>
  );
}

/** The same actions as buttons with their words, for a bar over one object. */
export function ActionButtons({ actions }: { actions: Given }) {
  return (
    <>
      {(actions.filter(Boolean) as RowAction[]).map((a) => (
        <Button key={a.key} size="sm" variant={a.danger ? 'danger' : 'default'} icon={<a.icon size={14} />} disabled={a.disabled}
          data-testid={a.testId ?? `act-${a.key}`} onClick={(e) => a.onClick(e.currentTarget)}>{a.label}</Button>
      ))}
    </>
  );
}

/** The last column of a list: each row's actions. */
export function actionsColumn<T, M = unknown>(of: (row: T, meta: M) => Given) {
  return { key: 'actions', title: '', className: 'col-actions', hideable: false as const, render: (row: T, meta: M): ReactNode => <RowActions actions={of(row, meta)} /> };
}
