import { type ReactNode } from 'react';
import clsx from 'clsx';
import { AnimatePresence, motion } from 'framer-motion';
import { IconChevronRight } from '../icons';

export interface SectionDividerProps {
  children: ReactNode;
  className?: string;
}

/** Small uppercase heading with a rule above it, splitting a form into parts. */
export function SectionDivider({ children, className }: SectionDividerProps) {
  return <div className={clsx('section-divider', className)}>{children}</div>;
}

/** Content that grows open and shrinks closed; what follows it moves along. */
export function Fold({ open, children }: { open: boolean; children: ReactNode }) {
  return (
    <AnimatePresence initial={false}>
      {open && (
        <motion.div
          // cut off only while it moves: menus and focus rings reach past it
          initial={{ height: 0, opacity: 0, overflow: 'hidden' }}
          animate={{ height: 'auto', opacity: 1, transitionEnd: { overflow: 'visible' } }}
          exit={{ height: 0, opacity: 0, overflow: 'hidden' }}
          transition={{ duration: 0.2, ease: 'easeOut' }}
        >
          {children}
        </motion.div>
      )}
    </AnimatePresence>
  );
}

export interface CollapsibleProps {
  title: ReactNode;
  open: boolean;
  onToggle: (open: boolean) => void;
  children: ReactNode;
  testId?: string;
}

/**
 * A SectionDivider that shows / hides the content below it. The content is
 * rendered as siblings (no wrapper), so the parent's gap still applies.
 */
export function Collapsible({ title, open, onToggle, children, testId }: CollapsibleProps) {
  return (
    <>
      <div
        className="section-divider collapsible"
        role="button"
        tabIndex={0}
        aria-expanded={open}
        data-testid={testId}
        onClick={() => onToggle(!open)}
        onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onToggle(!open); } }}
      >
        <IconChevronRight className="section-caret" size={12} strokeWidth={2.5} />
        {title}
      </div>
      {open && children}
    </>
  );
}
