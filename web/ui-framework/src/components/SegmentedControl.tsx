import { useId, type ReactNode } from 'react';
import clsx from 'clsx';
import { motion, PresenceContext } from 'framer-motion';
import { HoverTip } from './HoverTip';

export interface SegmentedItem<K extends string = string> {
  key: K;
  label: ReactNode;
  /** Icon before the label. */
  icon?: ReactNode;
  /** Small number after the label. */
  count?: number;
  /** Colour of the selected segment: warn (orange) / danger (red). */
  tone?: 'warn' | 'danger';
  disabled?: boolean;
  /** A line on what the choice does, shown on hover. */
  tip?: ReactNode;
  testId?: string;
}

export interface SegmentedControlProps<K extends string = string> {
  items: SegmentedItem<K>[];
  value: K;
  onChange: (key: K) => void;
  /** md (30px; forms and dialogs) or sm (24px; toolbars, card headers). */
  size?: 'sm' | 'md';
  /** Stretch to the row's width, the segments sharing it. */
  full?: boolean;
  /** A pill track and pill segments (mode choices) instead of the squared look. */
  round?: boolean;
  className?: string;
  'aria-label'?: string;
}

const slide = { type: 'spring', stiffness: 520, damping: 40, mass: 0.9 } as const;

/**
 * A single choice among a few (range, level, mode …): a squared track, the
 * chosen segment a block in the primary colour (or its tone's) that slides
 * from one to the next. Its own width unless full.
 */
export function SegmentedControl<K extends string = string>({ items, value, onChange, size = 'md', full, round, className, ...rest }: SegmentedControlProps<K>) {
  const id = useId();
  return (
    <div className={clsx('hy-seg', `hy-seg-${size}`, full && 'hy-seg-full', round && 'hy-seg-round', className)} role="radiogroup" aria-label={rest['aria-label']}>
      {items.map((it) => {
        const on = value === it.key;
        const button = (
          <button
            key={it.key}
            type="button"
            role="radio"
            aria-checked={on}
            disabled={it.disabled}
            className={clsx(on && 'on', it.tone && `tone-${it.tone}`)}
            onClick={() => { if (!on) onChange(it.key); }}
            data-testid={it.testId}
          >
            {/* The block stays out of an enclosing AnimatePresence: once it
                has moved it never finished its exit, so a sliding tab panel
                holding this control stayed, unseen, over the next one. */}
            {on && (
              <PresenceContext.Provider value={null}>
                <motion.span className="hy-seg-thumb" layoutId={`hy-seg-${id}`} transition={slide} aria-hidden="true" />
              </PresenceContext.Provider>
            )}
            <span className="hy-seg-label">
              {it.icon && <span className="hy-seg-icon">{it.icon}</span>}
              {it.label}
              {it.count !== undefined && <b>{it.count}</b>}
            </span>
          </button>
        );
        if (!it.tip) return button;
        // a disabled button takes no pointer: its tip (why) is on a wrapper
        return it.disabled
          ? <HoverTip key={it.key} label={it.tip}><span className="hy-seg-wrap">{button}</span></HoverTip>
          : <HoverTip key={it.key} label={it.tip}>{button}</HoverTip>;
      })}
    </div>
  );
}
