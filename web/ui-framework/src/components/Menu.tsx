import type { ReactNode } from 'react';
import clsx from 'clsx';
import { HoverCard } from './HoverTip';
import { IconCheck, IconChevronRight, type IconComponent } from '../icons';

/*
 * The rows of a menu. The menu itself is a HoverCard with `menu`; there is
 * no menu that opens by clicks only.
 */

export interface MenuItemProps {
  icon?: IconComponent;
  children: ReactNode;
  /** Secondary text at the right end (e.g. the current value). */
  meta?: ReactNode;
  danger?: boolean;
  disabled?: boolean;
  onClick?: () => void;
  testId?: string;
}

export function MenuItem({ icon: Icon, children, meta, danger, disabled, onClick, testId }: MenuItemProps) {
  return (
    <button type="button" role="menuitem" className={clsx('hy-dropdown-item', danger && 'danger')}
      disabled={disabled} onClick={onClick} data-testid={testId}>
      {Icon && <Icon />}
      <span>{children}</span>
      {meta !== undefined && <span className="hy-dd-meta">{meta}</span>}
    </button>
  );
}

export interface MenuRadioItemProps {
  icon?: IconComponent;
  checked: boolean;
  children: ReactNode;
  onClick: () => void;
  testId?: string;
}

/** One choice of a set; the current one carries a check mark, at the end of its row. */
export function MenuRadioItem({ icon: Icon, checked, children, onClick, testId }: MenuRadioItemProps) {
  return (
    <button type="button" role="menuitemradio" aria-checked={checked}
      className={clsx('hy-dropdown-item', checked && 'current')} onClick={onClick} data-testid={testId}>
      {Icon && <Icon />}
      <span>{children}</span>
      <span className="hy-dd-check">{checked && <IconCheck />}</span>
    </button>
  );
}

export interface MenuSubProps {
  icon?: IconComponent;
  label: ReactNode;
  meta?: ReactNode;
  /** The choices; gets close() to shut after one. */
  children: ReactNode | ((close: () => void) => ReactNode);
  className?: string;
  testId?: string;
}

/** A row whose choices open beside it. */
export function MenuSub({ icon: Icon, label, meta, children, className, testId }: MenuSubProps) {
  return (
    <HoverCard menu side="right" className={className} content={children}>
      <button type="button" role="menuitem" className="hy-dropdown-item" data-testid={testId}>
        {Icon && <Icon />}
        <span>{label}</span>
        {meta !== undefined && <span className="hy-dd-meta">{meta}</span>}
        <IconChevronRight className="hy-dd-caret" size={14} />
      </button>
    </HoverCard>
  );
}

export function MenuSeparator() {
  return <div className="hy-dd-divider" role="separator" />;
}

export interface MenuCheckProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  children: ReactNode;
  /** Small count at the right end. */
  count?: ReactNode;
  testId?: string;
}

/** A checkbox row (view options inside an action menu). */
export function MenuCheck({ checked, onChange, children, count, testId }: MenuCheckProps) {
  return (
    <label className="hy-menu-check" data-testid={testId}>
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>{children}</span>
      {count !== undefined && <span className="hy-menu-check-count">{count}</span>}
    </label>
  );
}
