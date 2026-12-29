import { useEffect, useRef, useState, type ReactNode } from 'react';
import clsx from 'clsx';
import { IconPencil } from '../icons';

export interface EditableTitleProps {
  /** The name the title shows and edits. */
  value: string;
  /** Called as the name is typed (the dialog saves it with its other fields). */
  onChange: (value: string) => void;
  /** A small caption above the name: what the dialog does ("Edit gateway"). */
  kicker?: ReactNode;
  /** Shown, muted, while the name is empty. */
  placeholder?: string;
  /** Accessible name and hover label of the title while it can be edited. */
  editLabel: string;
  /** Start in the editor (a new item has no name yet). */
  autoEdit?: boolean;
  /** Read only: the name shows, it cannot be changed. */
  disabled?: boolean;
  /** Hover label while read only: why it cannot be changed. */
  disabledHint?: string;
  /** An error under the name. */
  error?: string;
  /** Rewrites what is typed (e.g. lower case only). */
  sanitize?: (value: string) => string;
  maxLength?: number;
  testId?: string;
}

/**
 * A dialog or card title that is the item's name: a click turns it into a
 * field in place; Enter or leaving keeps the name, Escape puts back the one
 * it had when the editing began.
 */
export function EditableTitle({
  value, onChange, kicker, placeholder, editLabel, autoEdit, disabled, disabledHint, error, sanitize, maxLength, testId,
}: EditableTitleProps) {
  const [editing, setEditing] = useState(!!autoEdit && !disabled);
  const before = useRef(value);
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (!editing) return;
    const el = input.current;
    if (!el) return;
    el.focus();
    if (!autoEdit || value) el.select();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [editing]);
  // an error brings the field back, focused, so it can be put right
  useEffect(() => {
    if (!error || disabled) return;
    setEditing(true);
    requestAnimationFrame(() => input.current?.focus());
  }, [error, disabled]);

  const start = () => {
    if (disabled) return;
    before.current = value;
    setEditing(true);
  };
  const finish = () => { if (value.trim() || !autoEdit) setEditing(false); };

  return (
    <span className={clsx('hy-etitle', error && 'error', disabled && 'disabled')} data-testid={testId}>
      {kicker && <span className="hy-etitle-kicker">{kicker}</span>}
      {editing ? (
        <input
          ref={input}
          className="hy-etitle-input"
          // a name, typed as is: macOS' automatic capitals would turn
          // "dev1" into "Dev1"
          autoCapitalize="off"
          autoCorrect="off"
          spellCheck={false}
          value={value}
          placeholder={placeholder}
          maxLength={maxLength}
          aria-label={editLabel}
          aria-invalid={!!error}
          onChange={(e) => onChange(sanitize ? sanitize(e.target.value) : e.target.value)}
          onBlur={finish}
          onKeyDown={(e) => {
            if (e.key === 'Enter') { e.preventDefault(); finish(); }
            if (e.key === 'Escape') {
              // the dialog stays open: Escape here only leaves the field
              e.preventDefault();
              e.stopPropagation();
              onChange(before.current);
              setEditing(false);
            }
          }}
        />
      ) : (
        <button type="button" className="hy-etitle-text" onClick={start} disabled={disabled}
          aria-label={disabled ? undefined : editLabel} title={disabled ? disabledHint : editLabel}>
          <span className={clsx(!value && 'placeholder')}>{value || placeholder}</span>
          {!disabled && <IconPencil size={14} className="hy-etitle-pen" />}
        </button>
      )}
      {error && <span className="hy-etitle-error" role="alert">{error}</span>}
    </span>
  );
}
