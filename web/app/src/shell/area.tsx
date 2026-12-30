// The frame has two navigation columns: the icon rail picks the page, the
// directory lists the page's objects (nodes, networks, sets, sub-pages).
// A page puts its directory in <AreaPanel>, usually through <AreaList>.
import { createContext, useContext, useEffect, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import clsx from 'clsx';
import { HoverTip, IconCheck } from '@hy2scale/ui';
import { useColumn, useCrumbs } from '@/store/layout';
import { offProps, useBarActions } from '@/store/barActions';
import { useScopeResults } from '@/store/searchScope';

export const PanelContext = createContext<HTMLElement | null>(null);

export function AreaPanel({ children }: { children: ReactNode }) {
  const panel = useContext(PanelContext);
  useEffect(() => {
    useColumn.setState((s) => ({ lists: s.lists + 1 }));
    return () => useColumn.setState((s) => ({ lists: s.lists - 1 }));
  }, []);
  return panel ? createPortal(children, panel) : null;
}

export interface AreaItem {
  key: string;
  label: string;
  /** status dot or icon before the label */
  lead?: ReactNode;
  /** right-hand detail (count, latency ...) */
  meta?: ReactNode;
  /** the item it belongs to, for the path in the content bar */
  parent?: string;
  active?: boolean;
  /** tree depth (node paths, members under their network) */
  depth?: number;
  muted?: boolean;
  disabled?: boolean;
  /** gets the item's element (a dialog can open from it) */
  onClick?: (el: HTMLElement) => void;
  /** double click (or Enter on the item shown): open the item's details */
  onOpen?: (el: HTMLElement) => void;
  testId?: string;
}

export interface AreaGroup { key: string; label?: string; items: AreaItem[] }

/** The usual directory: the page's actions, then its objects in groups. */
export function AreaList({ count, groups, empty }: { count?: number; groups: AreaGroup[]; empty?: ReactNode }) {
  const none = groups.every((g) => g.items.length === 0);
  const current = groups.flatMap((g) => g.items).find((it) => it.active && it.key !== 'all'); // "all" is the page itself
  useEffect(() => {
    useCrumbs.getState().set({ count, current: current?.label, parent: current?.parent });
  }, [count, current?.label, current?.parent]);
  useEffect(() => () => useCrumbs.getState().set(null), []);
  const actions = useBarActions((x) => x.actions);
  // the search on this page finds what is listed here
  useScopeResults((q) => groups.flatMap((g) => g.items.filter((it) => it.key !== 'all' && it.onClick && !it.disabled
    && [it.label, it.parent, g.label].some((x) => x?.toLowerCase().includes(q))).map((it) => ({
    key: `${g.key}:${it.key}`, label: it.label, sub: it.parent ?? g.label, icon: it.lead, run: () => it.onClick!(document.body),
  }))));
  const closeDrawer = () => useColumn.getState().setDrawer(false);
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
      <div className="area-panel-list" data-testid="panel-list">
        {none && empty && <div className="area-panel-empty">{empty}</div>}
        {groups.map((g) => g.items.length > 0 && (
          <div key={g.key} className="area-panel-group">
            {g.label && <div className="area-panel-label">{g.label}</div>}
            {g.items.map((it) => {
              const off = it.disabled || !it.onClick;
              return (
                <div key={it.key} role="button" tabIndex={it.disabled ? -1 : 0} data-testid={it.testId} data-key={it.key} title={it.label}
                  aria-current={it.active || undefined} aria-disabled={it.disabled || undefined}
                  className={clsx('area-panel-item', it.active && 'active', it.muted && 'muted', off && 'static', it.disabled && 'disabled')}
                  style={it.depth ? { paddingLeft: 10 + it.depth * 14 } : undefined}
                  onClick={off ? undefined : (e) => { closeDrawer(); it.onClick!(e.currentTarget); }}
                  onDoubleClick={off ? undefined : (e) => it.onOpen?.(e.currentTarget)}
                  onKeyDown={(e) => {
                    if (off || (e.key !== 'Enter' && e.key !== ' ')) return;
                    e.preventDefault();
                    if (e.key === 'Enter' && it.active && it.onOpen) it.onOpen(e.currentTarget);
                    else it.onClick!(e.currentTarget);
                  }}>
                  {it.lead}
                  <span className="area-panel-name">{it.label}</span>
                  {it.meta !== undefined && <span className="meta">{it.meta}</span>}
                </div>
              );
            })}
          </div>
        ))}
      </div>
    </AreaPanel>
  );
}

/** A status dot for directory items. */
export const Dot = ({ tone }: { tone: 'green' | 'red' | 'orange' | 'blue' | 'gray' }) => <span className={clsx('area-dot', tone)} />;
