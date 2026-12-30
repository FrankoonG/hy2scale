// The frame has two navigation columns: the icon rail picks the page, the
// directory lists the page's objects (nodes, networks, sets, sub-pages) or,
// where the content is itself a list, what to filter it by.
// A page puts its directory in <AreaPanel>, usually through <AreaList>.
import { createContext, useContext, useEffect, useLayoutEffect, useRef, type MouseEvent, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useTranslation } from 'react-i18next';
import clsx from 'clsx';
import { HoverTip, IconCheck, IconChevronRight, RowActions, boolCodec, useStoredState, type RowAction } from '@hy2scale/ui';
import { useColumn, useCrumbs } from '@/store/layout';
import { offProps, useBarActions } from '@/store/barActions';
import { useScopeResults } from '@/store/searchScope';

export const PanelContext = createContext<HTMLElement | null>(null);

const GHOST_MS = 260; // a little more than the column's transition
let ghost: { el: HTMLElement; timer: number } | null = null;
function dropGhost() {
  if (!ghost) return;
  window.clearTimeout(ghost.timer);
  ghost.el.remove();
  ghost = null;
}
/** A still picture of the directory, for the column to close over once its page is gone. */
function leaveGhost(panel: HTMLElement) {
  dropGhost();
  if (!panel.childElementCount) return;
  const el = panel.cloneNode(true) as HTMLElement;
  el.classList.add('ghost');
  el.inert = true;
  el.setAttribute('aria-hidden', 'true');
  for (const x of [el, ...el.querySelectorAll('[data-testid],[id]')]) { x.removeAttribute('data-testid'); x.removeAttribute('id'); }
  panel.after(el);
  el.scrollTop = panel.scrollTop;
  ghost = { el, timer: window.setTimeout(dropGhost, GHOST_MS) };
}

export function AreaPanel({ children }: { children: ReactNode }) {
  const panel = useContext(PanelContext);
  // on a page opened directly the column's element comes only after the first render
  const at = useRef(panel);
  at.current = panel;
  // before the paint: from one page to another the column does not move
  useLayoutEffect(() => {
    dropGhost();
    useColumn.setState((s) => ({ lists: s.lists + 1 }));
    return () => {
      if (at.current) leaveGhost(at.current);
      useColumn.setState((s) => ({ lists: s.lists - 1 }));
    };
  }, []);
  return panel ? createPortal(children, panel) : null;
}

export interface AreaItem {
  key: string;
  label: string;
  /** status dot or icon before the label */
  lead?: ReactNode;
  /** small marks after the label */
  tags?: ReactNode;
  /** right-hand detail (count, latency ...) */
  meta?: ReactNode;
  /** a second, quieter line, and what stands at its right end */
  sub?: ReactNode;
  subMeta?: ReactNode;
  /** the item it belongs to, for the path in the content bar */
  parent?: string;
  active?: boolean;
  /** ticked or not: a choice among several, not a place to go */
  check?: boolean;
  /** ticks this one alone */
  onOnly?: () => void;
  /** tree depth (node paths, members under their network) */
  depth?: number;
  muted?: boolean;
  disabled?: boolean;
  /** gets the item's element (a dialog can open from it) */
  onClick?: (el: HTMLElement) => void;
  /** double click (or Enter on the item shown): open the item's details */
  onOpen?: (el: HTMLElement) => void;
  /** what can be done to it: a menu at its end */
  actions?: (RowAction | false)[];
  /** narrow screens: the drawer stays open (filters) */
  keep?: boolean;
  testId?: string;
}

export interface AreaGroup {
  key: string;
  label?: string;
  items: AreaItem[];
  /** controls of its own, instead of items */
  body?: ReactNode;
  /** its label folds it, remembered under this name; shut at first */
  fold?: string;
  shut?: boolean;
  /** beside the label (how many are ticked) */
  note?: ReactNode;
  /** a group of the user's: marks after its name and controls at the end, shown without items too */
  marks?: ReactNode;
  tools?: ReactNode;
}

/** The part of useSelection a directory needs to pick several items. */
interface Picking { selected: Set<string>; count: number; toggle: (key: string) => void; selectKeys: (keys: string[]) => void }

/**
 * The usual directory: the page's actions, then its objects in groups. With
 * `selection` several can be picked: the box at an item's start, Ctrl or
 * Shift with the click.
 */
export function AreaList({ count, groups, empty, selection }: { count?: number; groups: AreaGroup[]; empty?: ReactNode; selection?: Picking }) {
  const all = groups.flatMap((g) => g.items);
  const none = all.length === 0 && !groups.some((g) => g.body);
  const shown = all.filter((it) => it.active && it.key !== 'all'); // "all" is the page itself
  const current = shown.map((it) => it.label).join(' · ') || undefined;
  const parent = shown.length === 1 ? shown[0].parent : undefined;
  useEffect(() => { useCrumbs.getState().set({ count, current, parent }); }, [count, current, parent]);
  useEffect(() => () => useCrumbs.getState().set(null), []);
  const own = useBarActions();
  const actions = own.sub ? [] : own.actions;
  // the search on this page finds what is listed here
  useScopeResults((q) => groups.flatMap((g) => g.items.filter((it) => it.key !== 'all' && it.check === undefined && it.onClick && !it.disabled
    && [it.label, it.parent, g.label].some((x) => x?.toLowerCase().includes(q))).map((it) => ({
    key: `${g.key}:${it.key}`, label: it.label, sub: it.parent ?? g.label, icon: it.lead, run: () => it.onClick!(document.body),
  }))));
  const closeDrawer = () => useColumn.getState().setDrawer(false);

  // where a Shift range starts
  const anchor = useRef<string | null>(null);
  const pick = (e: MouseEvent, key: string, box: boolean): boolean => {
    if (!selection) return false;
    const from = anchor.current;
    const order = all.map((it) => it.key);
    if (e.shiftKey && from && order.includes(from)) {
      const [a, b] = [order.indexOf(from), order.indexOf(key)].sort((x, y) => x - y);
      selection.selectKeys(order.slice(a, b + 1));
      return true;
    }
    anchor.current = key;
    if (!box && !e.ctrlKey && !e.metaKey) return false;
    selection.toggle(key);
    return true;
  };
  const item = (it: AreaItem) => <Item key={it.key} it={it} pick={pick} selection={selection} closeDrawer={closeDrawer} />;

  return (
    <AreaPanel>
      {actions.length > 0 && (
        <div className="area-panel-group area-actions" data-testid="panel-actions">
          {actions.map((a) => {
            const row = (
              <button type="button" key={a.id} {...offProps(a)} aria-pressed={a.active} data-testid={a.testId}
                className={clsx('area-panel-item area-action', a.danger && 'danger')}
                onClick={(e) => { if (a.disabled) return; closeDrawer(); a.onClick(e); }}>
                {a.icon}<span className="area-panel-name">{a.label}</span>
                {a.active && <IconCheck size={14} className="area-check" />}
              </button>
            );
            return a.hover ? <HoverTip key={a.id} label={a.hover} side="right">{row}</HoverTip> : row;
          })}
        </div>
      )}
      <div className={clsx('area-panel-list', selection && selection.count > 1 && 'picking')} data-testid="panel-list">
        {none && empty && <div className="area-panel-empty">{empty}</div>}
        {groups.map((g) => (g.items.length > 0 || g.body || g.tools) && <Group key={g.key} g={g}>{g.body ?? g.items.map(item)}</Group>)}
      </div>
    </AreaPanel>
  );
}

function Group({ g, children }: { g: AreaGroup; children: ReactNode }) {
  const [shut, setShut] = useStoredState(`hy-fold:${g.fold ?? ''}`, !!g.shut, boolCodec);
  const closed = !!g.fold && shut;
  return (
    <div className="area-panel-group" data-group={g.key}>
      {g.label && (g.fold ? (
        <button type="button" className="area-panel-label fold" aria-expanded={!closed} onClick={() => setShut(!shut)} data-testid={`fold-${g.key}`}>
          <IconChevronRight size={12} className={clsx(!closed && 'rot-90')} /><span>{g.label}</span>{g.note !== undefined && <span className="note">{g.note}</span>}
        </button>
      ) : g.tools ? (
        <div className="area-panel-label own" data-testid={`group-${g.key}`}>
          <span className="name" title={g.label}>{g.label}</span>{g.marks}<span className="area-panel-tools">{g.tools}</span>
        </div>
      ) : <div className="area-panel-label">{g.label}</div>)}
      {g.fold ? <div className={clsx('area-fold', closed && 'shut')}><div>{children}</div></div> : children}
    </div>
  );
}

function Item({ it, pick, selection, closeDrawer }: {
  it: AreaItem; pick: (e: MouseEvent, key: string, box: boolean) => boolean; selection?: Picking; closeDrawer: () => void;
}) {
  const { t } = useTranslation();
  const off = it.disabled || !it.onClick;
  const ticks = it.check !== undefined;
  const picked = !!selection && selection.selected.has(it.key);
  const go = (el: HTMLElement) => { if (!it.keep && !ticks) closeDrawer(); it.onClick!(el); };
  return (
    <div role={ticks ? 'checkbox' : 'button'} aria-checked={ticks ? it.check : undefined} tabIndex={it.disabled ? -1 : 0}
      data-testid={it.testId} data-key={it.key} title={it.label}
      aria-current={it.active || undefined} aria-disabled={it.disabled || undefined}
      className={clsx('area-panel-item', it.active && 'active', picked && !it.active && 'picked', it.muted && 'muted', off && 'static', it.disabled && 'disabled',
        it.sub !== undefined && 'two', it.actions && 'has-actions', ticks && !it.check && 'unticked')}
      style={it.depth ? { paddingLeft: 10 + it.depth * 14 } : undefined}
      onClick={off ? undefined : (e) => { if (!pick(e, it.key, false)) go(e.currentTarget); }}
      onDoubleClick={off ? undefined : (e) => { if (!e.ctrlKey && !e.metaKey && !e.shiftKey) it.onOpen?.(e.currentTarget); }}
      onKeyDown={(e) => {
        if (e.target !== e.currentTarget || off || (e.key !== 'Enter' && e.key !== ' ')) return;
        e.preventDefault();
        if (e.key === 'Enter' && it.active && it.onOpen) it.onOpen(e.currentTarget);
        else go(e.currentTarget);
      }}>
      {selection ? (
        <span className="area-lead">
          {it.lead}
          <input type="checkbox" className="area-pick" checked={picked} readOnly tabIndex={-1} aria-label={it.label} data-testid="area-pick"
            onClick={(e) => { e.stopPropagation(); pick(e, it.key, true); }} onDoubleClick={(e) => e.stopPropagation()} />
        </span>
      ) : ticks ? <span className={clsx('area-tick', it.check && 'on')}>{it.check && <IconCheck size={12} strokeWidth={3} />}</span> : it.lead}
      <span className="area-text">
        <span className="area-line">
          <span className="area-panel-name">{it.label}</span>
          {it.tags}
          {it.meta !== undefined && <span className="meta">{it.meta}</span>}
        </span>
        {it.sub !== undefined && <span className="area-line sub"><span className="area-sub">{it.sub}</span>{it.subMeta !== undefined && <span className="meta">{it.subMeta}</span>}</span>}
      </span>
      {it.onOnly && <button type="button" className="area-only" tabIndex={-1} onClick={(e) => { e.stopPropagation(); it.onOnly!(); }}>{t('app.only')}</button>}
      {it.actions && <span className="area-more" onDoubleClick={(e) => e.stopPropagation()}><RowActions menuOnly actions={it.actions} /></span>}
    </div>
  );
}

/** A status dot for directory items. */
export const Dot = ({ tone }: { tone: 'green' | 'red' | 'orange' | 'blue' | 'gray' }) => <span className={clsx('area-dot', tone)} />;
