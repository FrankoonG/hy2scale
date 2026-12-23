import { useEffect, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, useReducedMotionConfig as useReducedMotion } from 'framer-motion';
import clsx from 'clsx';
import { IconX } from '../icons';

export interface ActionDockProps {
  /** Shown while true: it rises from the bottom, and sinks away when false. */
  open: boolean;
  /** What is pending ("Unsaved changes", "3 selected"). */
  label: ReactNode;
  /** The actions, right-aligned. */
  children: ReactNode;
  /** Changing it shakes the dock (an attempt to leave with edits pending). */
  nudge?: number;
  /** An × at the left end that drops what is pending (a selection). */
  onDismiss?: () => void;
  dismissLabel?: string;
  className?: string;
  testId?: string;
}

/**
 * A floating bar at the bottom of the window for what is pending on the
 * page: unsaved edits (Revert / Save) or a selection (its actions). It
 * exists only while there is something pending.
 */
export function ActionDock({ open, label, children, nudge = 0, onDismiss, dismissLabel, className, testId }: ActionDockProps) {
  const reduce = useReducedMotion();
  // the page keeps room under its content while the dock stands over it
  useEffect(() => {
    if (!open) return;
    document.body.toggleAttribute('data-dock', true);
    return () => { document.body.removeAttribute('data-dock'); };
  }, [open]);
  const away = reduce ? { opacity: 0, x: '-50%', y: 0, scale: 1 } : { opacity: 0, x: '-50%', y: 72, scale: 0.96 };
  return createPortal(
    <AnimatePresence>
      {open && (
        <motion.div
          key="dock"
          className={clsx('hy-dock', className)}
          role="region"
          aria-live="polite"
          data-testid={testId}
          initial={away}
          animate={{ opacity: 1, x: '-50%', y: 0, scale: 1 }}
          exit={{ ...away, transition: { duration: 0.18, ease: [0.4, 0, 1, 1] } }}
          transition={{ type: 'spring', stiffness: 460, damping: 40, mass: 0.9 }}
        >
          <motion.div
            className="hy-dock-inner"
            key={nudge}
            initial={false}
            animate={nudge && !reduce ? { x: [0, -10, 9, -6, 4, 0] } : { x: 0 }}
            transition={{ duration: 0.42, ease: 'easeOut' }}
          >
            {onDismiss && (
              <button type="button" className="hy-dock-x" onClick={onDismiss} aria-label={dismissLabel} title={dismissLabel} data-testid={testId && `${testId}-x`}>
                <IconX size={16} />
              </button>
            )}
            <span className="hy-dock-label">{label}</span>
            <span className="hy-dock-actions">{children}</span>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>,
    document.body,
  );
}
