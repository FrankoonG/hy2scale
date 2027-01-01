import { useRef, type MouseEvent, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import clsx from 'clsx';
import { HoverCard, HoverTip, IconEllipsisVertical, useMediaQuery, type IconComponent, type RowAction } from '@hy2scale/ui';

/** An action in the content bar: always an icon, named on hover. */
export function BarButton({ icon: Icon, label, onClick, active, danger, primary, disabled, loading, tip, testId }: {
  icon: IconComponent; label: string; onClick: (e: MouseEvent<HTMLButtonElement>) => void;
  /** a switch that is on */
  active?: boolean;
  danger?: boolean;
  /** what the page waits for (unsaved changes): filled while it can be pressed */
  primary?: boolean;
  disabled?: boolean; loading?: boolean;
  /** shown on hover instead of the label (why it is off) */
  tip?: ReactNode;
  testId?: string;
}) {
  const off = disabled || loading;
  return (
    <HoverTip label={tip ?? label}>
      <button type="button" className={clsx('con-icon', active && 'active', danger && 'danger', primary && 'primary')}
        aria-label={label} aria-pressed={active} aria-busy={loading || undefined} data-testid={testId}
        {...(tip ? { 'aria-disabled': off || undefined } : { disabled: off })}
        onClick={(e) => { if (!off) onClick(e); }}>
        {loading ? <span className="hy-spinner sm" /> : <Icon size={16} />}
      </button>
    </HoverTip>
  );
}

/** One object's actions in the content bar; those that need their words are in a menu. */
export function BarActions({ actions }: { actions: (RowAction | false | null | undefined)[] }) {
  const { t } = useTranslation();
  const more = useRef<HTMLButtonElement>(null);
  const narrow = useMediaQuery('(max-width: 768px)');
  const all = actions.filter(Boolean) as RowAction[];
  const icons = all.filter((a) => !a.menu);
  const room = narrow ? 2 : icons.length;
  const inline = icons.length > room ? icons.slice(0, room) : icons;
  const rest = all.filter((a) => !inline.includes(a));
  return (
    <>
      {inline.map((a) => (
        <BarButton key={a.key} icon={a.icon} label={a.label} danger={a.danger} disabled={a.disabled}
          onClick={(e) => a.onClick(e.currentTarget)} testId={a.testId ?? `act-${a.key}`} />
      ))}
      {rest.length > 0 && (
        <HoverCard menu className="con-menu" content={(close) => rest.map((a) => (
          <button key={a.key} type="button" role="menuitem" className={clsx('hy-dropdown-item', a.danger && 'danger')} disabled={a.disabled}
            data-testid={a.testId ?? `act-${a.key}`} onClick={() => { close(); if (more.current) a.onClick(more.current); }}>
            <a.icon /><span>{a.label}</span>
          </button>
        ))}>
          <button ref={more} type="button" className="con-icon" aria-label={t('app.moreActions')} data-testid="selection-more"><IconEllipsisVertical size={16} /></button>
        </HoverCard>
      )}
    </>
  );
}