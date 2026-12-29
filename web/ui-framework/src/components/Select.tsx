import { useState, useRef, useCallback } from 'react';
import { createPortal } from 'react-dom';
import clsx from 'clsx';
import { motion, AnimatePresence } from 'framer-motion';
import { useDropdownPosition } from '../hooks/useDropdownPosition';
import { useDismiss } from '../hooks/useDismiss';
import { IconChevronDown } from '../icons';
import { OptionTreeLines, type OptionTree } from './OptionTree';

export interface SelectOption {
  value: string;
  /** the text in the list */
  label: string;
  /** the text shown once chosen (default: label) */
  selectedLabel?: string;
  /** muted secondary text in the list */
  detail?: string;
  /** place in a tree: connector lines in the list */
  tree?: OptionTree;
  disabled?: boolean;
}

export interface SelectProps {
  options: SelectOption[];
  value?: string;
  onChange?: (e: { target: { value: string } }) => void;
  placeholder?: string;
  disabled?: boolean;
  className?: string;
  style?: React.CSSProperties;
  /** A search box at the top of a long list (filters by label, detail and value). */
  searchable?: boolean;
  searchPlaceholder?: string;
  testId?: string;
}

const MAX_HEIGHT = 240;

export function Select({ options, value, onChange, placeholder, disabled, className, style, searchable, searchPlaceholder, testId }: SelectProps) {
  const [open, setOpenState] = useState(false);
  const [query, setQuery] = useState('');
  const setOpen = useCallback((v: boolean) => { setOpenState(v); if (!v) setQuery(''); }, []);
  const ref = useRef<HTMLDivElement>(null);
  const btnRef = useRef<HTMLButtonElement>(null);
  const dropRef = useRef<HTMLDivElement>(null);
  const pos = useDropdownPosition(open, btnRef, MAX_HEIGHT);

  // Close on a press outside the trigger and the portalled list, or Escape
  useDismiss([ref, dropRef], () => setOpen(false), { enabled: open });

  const selected = options.find((o) => o.value === value);
  const label = selected?.selectedLabel || selected?.label || placeholder || '';

  const handleSelect = useCallback((val: string) => {
    setOpen(false);
    if (onChange) onChange({ target: { value: val } });
  }, [onChange, setOpen]);
  const q = query.trim().toLowerCase();
  const shown = searchable && q
    ? options.filter((o) => o.label.toLowerCase().includes(q) || o.value.toLowerCase().includes(q) || (o.detail || '').toLowerCase().includes(q))
    : options;

  const dropdownStyle = pos ? {
    position: 'fixed' as const,
    left: pos.left,
    width: pos.width,
    ...(pos.flip
      ? { bottom: window.innerHeight - pos.top, top: 'auto' as const }
      : { top: pos.top }),
  } : undefined;

  return (
    <div ref={ref} className={clsx('hy-select-wrap', className)} style={style}>
      <button
        ref={btnRef}
        type="button"
        className={clsx('hy-select', open && 'open')}
        onClick={() => !disabled && setOpen(!open)}
        disabled={disabled}
        data-testid={testId}
      >
        <span className={clsx('hy-select-label', !selected && 'placeholder')}>{label}</span>
        <IconChevronDown className="hy-select-arrow" size={14} />
      </button>
      {createPortal(
        <AnimatePresence>
          {open && pos && (
            <motion.div
              ref={dropRef}
              className="hy-dropdown hy-select-dropdown"
              style={{ ...dropdownStyle, maxHeight: Math.min(MAX_HEIGHT, pos.room), transformOrigin: pos.flip ? 'bottom' : 'top' }}
              initial={{ opacity: 0, scaleY: 0.6 }}
              animate={{ opacity: 1, scaleY: 1 }}
              exit={{ opacity: 0, scaleY: 0.6 }}
              transition={{ duration: 0.25, ease: [0.16, 1, 0.3, 1] }}
            >
              {searchable && (
                <div className="hy-select-search">
                  <input autoFocus value={query} placeholder={searchPlaceholder} onChange={(e) => setQuery(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') { e.preventDefault(); const first = shown.find((o) => !o.disabled); if (first) handleSelect(first.value); }
                    }} />
                </div>
              )}
              {shown.map((opt) => (
                <button
                  key={opt.value}
                  type="button"
                  className={clsx('hy-dropdown-item', opt.tree && 'hy-opt-treed', opt.value === value && 'active')}
                  disabled={opt.disabled}
                  onClick={() => handleSelect(opt.value)}
                >
                  <OptionTreeLines tree={opt.tree} />
                  <span className="hy-opt-label">{opt.label}</span>
                  {opt.detail && <span className="hy-opt-detail">{opt.detail}</span>}
                </button>
              ))}
            </motion.div>
          )}
        </AnimatePresence>,
        document.body,
      )}
    </div>
  );
}
