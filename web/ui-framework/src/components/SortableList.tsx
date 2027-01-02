import { useRef, useState, type ReactNode, type RefObject } from 'react';
import { PresenceContext, Reorder, useDragControls } from 'framer-motion';
import clsx from 'clsx';
import { IconGripVertical, IconX } from '../icons';

export interface SortableListProps<T extends { id: string | number }> {
  items: T[];
  /** New order after a drag. */
  onReorder: (items: T[]) => void;
  /** The row's editors (inputs, selects …) between grip and delete button. */
  renderItem: (item: T) => ReactNode;
  /** Delete button handler; the button shows while more than `minItems` rows exist. */
  onRemove?: (item: T) => void;
  /** Dashed "add" row under the list. */
  onAdd?: () => void;
  addLabel?: ReactNode;
  /** Accessible name / title of the delete button. */
  removeLabel: string;
  /** Rows that can never be deleted (default 1). */
  minItems?: number;
  /** The row's own end control in place of the delete button (null = none). */
  renderEnd?: (item: T) => ReactNode;
  /** Extra class of a row (e.g. a switched-off one). */
  rowClassName?: (item: T) => string | undefined;
  testId?: string;
  className?: string;
}

/**
 * An ordered list of editable rows: drag by the grip to reorder, × to
 * delete, dashed row to append. Row state stays with the caller.
 */
export function SortableList<T extends { id: string | number }>({
  items, onReorder, renderItem, onRemove, onAdd, addLabel, removeLabel, minItems = 1, renderEnd, rowClassName, testId, className,
}: SortableListProps<T>) {
  const ref = useRef<HTMLUListElement>(null);
  const many = items.length > 1;
  const removable = !!onRemove && items.length > minItems;
  return (
    <div className={clsx('hy-sortable', className)} data-testid={testId}>
      {/* Rows stay out of an enclosing AnimatePresence: Reorder items joined
          its exit and never finished it, so e.g. a sliding tab panel holding
          this list was never removed. */}
      <PresenceContext.Provider value={null}>
        <Reorder.Group ref={ref} axis="y" values={items} onReorder={onReorder} className="hy-sortable-list">
          {items.map((item) => (
            <Row key={item.id} item={item} draggable={many} constraintsRef={ref} className={rowClassName?.(item)}
              end={renderEnd ? renderEnd(item) : undefined}
              onRemove={!renderEnd && removable ? () => onRemove!(item) : undefined} removeLabel={removeLabel}>
              {renderItem(item)}
            </Row>
          ))}
        </Reorder.Group>
      </PresenceContext.Provider>
      {onAdd && <div className="hy-sortable-add" role="button" tabIndex={0} onClick={onAdd}
        onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onAdd(); } }}>{addLabel}</div>}
    </div>
  );
}

function Row<T>({ item, draggable, constraintsRef, className, end, onRemove, removeLabel, children }: {
  item: T;
  draggable: boolean;
  className?: string;
  end?: ReactNode;
  constraintsRef: RefObject<HTMLElement | null>;
  onRemove?: () => void;
  removeLabel: string;
  children: ReactNode;
}) {
  const controls = useDragControls();
  const [dragging, setDragging] = useState(false);
  return (
    <Reorder.Item
      value={item}
      layout="position" // rows slide to their place; one that grows is not stretched
      dragListener={false}
      dragControls={controls}
      dragConstraints={constraintsRef}
      dragElastic={0.1}
      onDragStart={() => { setDragging(true); document.body.classList.add('dragging-active'); }}
      onDragEnd={() => { setDragging(false); document.body.classList.remove('dragging-active'); }}
      className={clsx('hy-sortable-row', className, dragging && 'dragging')}
    >
      {draggable && (
        <div className="hy-sortable-grip" onPointerDown={(e) => controls.start(e)} aria-hidden="true">
          <IconGripVertical size={14} />
        </div>
      )}
      {children}
      {end}
      {onRemove && (
        <button type="button" className="hy-sortable-del" onClick={onRemove} title={removeLabel} aria-label={removeLabel}>
          <IconX size={16} />
        </button>
      )}
    </Reorder.Item>
  );
}
