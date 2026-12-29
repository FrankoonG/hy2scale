import { type ReactNode } from 'react';
import clsx from 'clsx';
import { HoverTip } from './HoverTip';
import { IconPanelLeftClose, IconPanelLeftOpen } from '../icons';

export interface SidebarItem {
  key: string;
  label: string;
  icon: ReactNode;
  disabled?: boolean;
}

/** A labelled group of nav items. Omit `label` for an unlabelled group. */
export interface SidebarSection {
  key: string;
  label?: string;
  items: SidebarItem[];
}

export interface SidebarProps {
  /** Flat item list (used when `sections` is not given). */
  items?: SidebarItem[];
  /** Grouped items, each group under a small category label. */
  sections?: SidebarSection[];
  /** Items pinned to the bottom of the sidebar, above the collapse toggle. */
  bottomItems?: SidebarItem[];
  activeKey: string;
  onSelect: (key: string) => void;
  mobile?: boolean;
  onClose?: () => void;
  logo?: ReactNode;
  /** Under the logo, above the navigation (the desktop client's connection switch). */
  header?: ReactNode;
  footer?: ReactNode;
  /** Icon-only rail. */
  collapsed?: boolean;
  /** Shows the collapse/expand toggle as the bottom-most item. */
  onToggleCollapse?: () => void;
  /** Accessible label / tooltip of the toggle. */
  toggleLabel?: string;
  /** Above the bottom items and their divider (the desktop client's mode button). */
  beforeBottom?: ReactNode;
}

export function Sidebar({
  items, sections, bottomItems, activeKey, onSelect, mobile, onClose, logo, header, footer,
  collapsed, onToggleCollapse, toggleLabel, beforeBottom,
}: SidebarProps) {
  const groups: SidebarSection[] = sections ?? [{ key: '_', items: items ?? [] }];

  // A collapsed rail names its icons with a hover label, not a system tooltip.
  const renderItem = (item: SidebarItem) => (
    <HoverTip key={item.key} label={item.label} side="right" disabled={!collapsed}>
      <button
        type="button"
        className={clsx('hy-sidebar-item', activeKey === item.key && 'active', item.disabled && 'disabled')}
        onClick={() => { if (!item.disabled) { onSelect(item.key); onClose?.(); } }}
        aria-label={collapsed ? item.label : undefined}
        data-nav={item.key}
      >
        {item.icon}
        <span className="hy-sidebar-label">{item.label}</span>
      </button>
    </HoverTip>
  );

  const hasBottom = (bottomItems && bottomItems.length > 0) || !!onToggleCollapse;

  return (
    <>
      {mobile && <div className="hy-modal-overlay" style={{ zIndex: 99 }} onClick={onClose} />}
      <aside className={clsx('hy-sidebar', mobile && 'open', collapsed && 'collapsed')}>
        {logo && <div className="hy-sidebar-logo">{logo}</div>}
        {header}
        <nav className="hy-sidebar-nav">
          {groups.map((g) => (
            <div key={g.key} className="hy-sidebar-group">
              {g.label && <div className="hy-sidebar-section" aria-hidden={collapsed || undefined}>{g.label}</div>}
              {g.items.map(renderItem)}
            </div>
          ))}
        </nav>
        {beforeBottom}
        {hasBottom && (
          <div className="hy-sidebar-bottom">
            {bottomItems?.map(renderItem)}
            {onToggleCollapse && bottomItems && bottomItems.length > 0 && <div className="hy-sidebar-divider" role="separator" />}
            {onToggleCollapse && (
              <button
                type="button"
                className="hy-sidebar-item hy-sidebar-toggle"
                onClick={onToggleCollapse}
                title={toggleLabel}
                aria-label={toggleLabel}
                aria-expanded={!collapsed}
                data-testid="sidebar-toggle"
              >
                {collapsed ? <IconPanelLeftOpen /> : <IconPanelLeftClose />}
              </button>
            )}
          </div>
        )}
        {footer && <div className="hy-sidebar-footer">{footer}</div>}
      </aside>
    </>
  );
}
