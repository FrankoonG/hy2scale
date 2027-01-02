import { useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import clsx from 'clsx';
import { HoverCard, HoverTip, IconChevronRight, IconEllipsisVertical, IconLayoutGrid, IconList, IconMenu, IconNetwork } from '@hy2scale/ui';
import { NoticeDot } from '@/components/Notices';
import ThemeMenu from '@/components/ThemeMenu';
import UserMenu from '@/components/UserMenu';
import { offProps, useBarActions } from '@/store/barActions';
import { useColumn, useContentBar, useCrumbs } from '@/store/layout';
import { setPageView, usePageView } from '@/store/pageView';

const PLACE = 32;
const VIEW_ICON = { canvas: IconNetwork, list: IconList, cards: IconLayoutGrid };

/**
 * The bar over the content: the path (the page, then what its directory
 * shows), and at the right the content's own actions. The title of a page
 * with two forms (a canvas or cards, and a list) switches them. While the directory
 * is not on screen the page's actions come here too, an icon each; those
 * without room fold into a "more" menu. A sub-page's are always here. The theme and the account end it.
 */
export default function ContentBar({ page, title, listShown, narrow, onMenu, search }: {
  page: string;
  title: string;
  /** the directory (with the page's actions) is on screen */
  listShown: boolean;
  narrow: boolean;
  /** opens the navigation drawer (narrow screens) */
  onMenu: () => void;
  /** the search field, while the directory's head is not there to hold it */
  search?: ReactNode;
}) {
  const { t } = useTranslation();
  const crumbs = useCrumbs();
  const { other } = usePageView(page);
  const OtherIcon = other && VIEW_ICON[other];
  const setSlot = useContentBar((x) => x.set);
  const hasList = useColumn((x) => x.lists > 0);
  const setDrawer = useColumn((x) => x.setDrawer);
  const all = useBarActions((x) => x.actions);
  const sub = useBarActions((x) => x.sub);
  const actions = listShown && !sub ? [] : all;

  const bar = useRef<HTMLDivElement>(null);
  const fill = useRef<HTMLSpanElement>(null);
  const row = useRef<HTMLDivElement>(null);
  const last = useRef<HTMLSpanElement>(null);
  const [places, setPlaces] = useState(8);
  useLayoutEffect(() => {
    const measure = () => {
      if (!fill.current || !row.current) return;
      // the name shown comes first: what it lacks is not room for icons
      const cut = last.current ? last.current.scrollWidth - last.current.clientWidth : 0;
      setPlaces(Math.max(1, Math.floor((fill.current.offsetWidth + row.current.offsetWidth - cut) / PLACE)));
    };
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(measure);
    for (const el of [bar.current, fill.current, last.current]) if (el) ro.observe(el);
    return () => ro.disconnect();
  }, [actions.length, crumbs.current, crumbs.parent, title]);

  const pinned = actions.filter((a) => a.pin);
  const loose = actions.filter((a) => !a.pin);
  const room = Math.max(1, Math.min(8, places) - pinned.length);
  const shown = loose.length > room ? loose.slice(0, room - 1) : loose;
  const extra = loose.slice(shown.length);

  const icon = (a: (typeof actions)[number]) => (
    <HoverTip key={a.id} label={a.hover ?? a.label}>
      <button type="button" className={clsx('con-icon', a.active && 'active', a.danger && 'danger')} {...offProps(a)}
        aria-label={a.label} onClick={(e) => { if (!a.disabled) a.onClick(e); }} data-testid={a.testId}>{a.icon}</button>
    </HoverTip>
  );

  return (
    <div className="con-bar" ref={bar} data-testid="content-bar">
      {narrow && (
        <button type="button" className="con-icon" onClick={onMenu} aria-label={t('app.menu')} data-testid="nav-open"><IconMenu size={18} /><NoticeDot /></button>
      )}
      {narrow && hasList && (
        <button type="button" className="con-icon" onClick={() => setDrawer(true)} aria-label={t('nav.showList')} data-testid="list-open"><IconList size={18} /></button>
      )}
      <nav className={clsx('con-crumbs', crumbs.current && 'sub')} data-testid="crumbs">
        <span className={clsx('con-crumb', !crumbs.current && 'last', other && 'views')} ref={crumbs.current ? undefined : last}>
          {other && OtherIcon ? (
            <HoverTip label={t(`view.${other}`)}>
              <button type="button" className="con-view" aria-label={`${title}: ${t(`view.${other}`)}`} onClick={() => setPageView(page, other)}
                data-testid="view-switch" data-to={other}><span>{title}</span><OtherIcon size={14} /></button>
            </HoverTip>
          ) : title}
        </span>
        {crumbs.count !== undefined && <span className="con-crumb-count">{crumbs.count}</span>}
        {crumbs.parent && <><IconChevronRight size={14} className="con-crumb-sep" /><span className="con-crumb">{crumbs.parent}</span></>}
        {crumbs.current && <><IconChevronRight size={14} className="con-crumb-sep" /><span className="con-crumb last" ref={last} title={crumbs.current}>{crumbs.current}</span></>}
      </nav>
      <span className="con-fill" ref={fill} />
      {search}
      <div className="con-content-actions" ref={setSlot} data-testid="content-actions" />
      <div className="con-actions" ref={row}>
        {shown.map(icon)}
        {extra.length > 0 && (
          <HoverCard menu className="con-menu" content={(close) => extra.map((a) => (
            <button key={a.id} type="button" className={clsx('hy-dropdown-item', a.danger && 'danger')} disabled={a.disabled} data-testid={a.testId}
              onClick={(e) => { close(); a.onClick(e); }}>{a.icon}<span>{a.label}</span></button>
          ))}>
            <button type="button" className="con-icon" aria-label={t('app.moreActions')} data-testid="bar-more"><IconEllipsisVertical size={16} /></button>
          </HoverCard>
        )}
        {pinned.map(icon)}
      </div>
      <div className="con-account">
        {!narrow && <ThemeMenu />}
        <UserMenu withTheme={narrow} />
      </div>
    </div>
  );
}
