import { type ReactNode, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import clsx from 'clsx';
import {
  HoverTip, Sidebar, useMediaQuery, type IconComponent, IconChevronLeft, IconChevronRight,
  IconLayoutDashboard, IconWaypoints, IconEthernetPort, IconSplit, IconUsers, IconServer, IconPlug,
  IconShieldCheck, IconScrollText, IconSettings, IconShare2, IconWrench, IconClipboardList,
} from '@hy2scale/ui';
import { useAuthStore } from '@/store/auth';
import { useNodeStore } from '@/store/node';
import { useColumn } from '@/store/layout';
import UserMenu from '@/components/UserMenu';
import VersionMenu from '@/components/VersionMenu';
import { usePageViewStore, isTopoPage } from '@/store/pageView';
import BrandLogo from '@/components/login/BrandLogo';
import ContentBar from '@/shell/ContentBar';
import { PanelContext } from '@/shell/area';
import { playAppEnter, takeHandoff } from '@/hooks/authTransition';
import { SELF_KEY } from '@/utils/nodeKeys';

// Navigation icons: one per page, matching what the page manages.
const icons: Record<string, IconComponent> = {
  overview: IconLayoutDashboard,   // dashboard
  nodes: IconWaypoints,            // mesh peers
  members: IconShare2,             // member networks
  interfaces: IconEthernetPort,    // network interfaces
  rules: IconSplit,                // traffic split by IP / domain
  users: IconUsers,
  proxies: IconServer,             // inbound proxy / VPN services
  endpoints: IconPlug,             // WireGuard endpoints
  tls: IconShieldCheck,            // certificates
  tools: IconWrench,               // network tests and a terminal
  audit: IconClipboardList,        // flow records
  logs: IconScrollText,
  settings: IconSettings,
};

const navGroups: { key: string; label?: string; items: string[] }[] = [
  { key: 'main', items: ['overview'] },
  { key: 'network', label: 'nav.groupNetwork', items: ['nodes', 'members', 'interfaces', 'rules'] },
  { key: 'access', label: 'nav.groupAccess', items: ['users', 'proxies', 'endpoints', 'tls'] },
];
const bottomNav = ['tools', 'audit', 'logs', 'settings'];
const navKeys = [...navGroups.flatMap((g) => g.items), ...bottomNav];
const navPath = (key: string) => `/${key}`;

/**
 * The frame: an icon rail for the pages, the page's directory (its actions
 * and objects), and the content under its own bar. The directory can be
 * hidden per page. On narrow screens the rail and the directory are
 * drawers.
 */
export default function MainLayout({ children }: { children: ReactNode }) {
  const { t } = useTranslation();
  // arriving from the login page: its divider slides in to the rail's edge
  useLayoutEffect(() => { const h = takeHandoff('login'); if (h) playAppEnter(h); }, []);
  const navigate = useNavigate();
  const location = useLocation();
  const node = useNodeStore((s) => s.node);
  const narrow = useMediaQuery('(max-width: 768px)');
  const [navOpen, setNavOpen] = useState(false);
  const [panel, setPanel] = useState<HTMLElement | null>(null);

  const forcePasswordChange = useAuthStore((s) => s.forcePasswordChange);
  const page = navKeys.find((k) => location.pathname.startsWith(navPath(k))) || 'overview';
  const view = usePageViewStore((s) => (isTopoPage(page) ? s.views[page] : 'list'));

  const hasList = useColumn((s) => s.lists > 0);
  const hidden = useColumn((s) => !!s.hidden[page]);
  const setHidden = useColumn((s) => s.setHidden);
  const drawer = useColumn((s) => s.drawer);
  const setDrawer = useColumn((s) => s.setDrawer);
  const listShown = hasList && !hidden && !narrow;

  // another page starts at its top, its drawers shut
  const content = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => { if (content.current) content.current.scrollTop = 0; setDrawer(false); }, [page, setDrawer]);
  useEffect(() => {
    if (!drawer) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape' && !e.defaultPrevented) setDrawer(false); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [drawer, setDrawer]);

  const navItem = (key: string) => {
    const Icon = icons[key];
    return { key, label: t(`nav.${key}`), icon: <Icon />, disabled: forcePasswordChange && key !== 'settings' };
  };

  const identity = (
    <div className="con-identity">
      {node?.name && (
        <button type="button" className="node-badge" title={t('app.selectSelfNode')} data-testid="node-badge"
          onClick={() => { setNavOpen(false); navigate('/nodes', { state: { select: SELF_KEY } }); }}>{node.name}</button>
      )}
      {node?.version && <VersionMenu version={node.version} />}
    </div>
  );

  return (
    <PanelContext.Provider value={panel}>
      <div className={clsx('con-shell', narrow && 'narrow')}>
        <Sidebar
          sections={navGroups.map((g) => ({ key: g.key, label: g.label ? t(g.label) : undefined, items: g.items.map(navItem) }))}
          bottomItems={bottomNav.map(navItem)}
          activeKey={page}
          onSelect={(key) => navigate(navPath(key))}
          mobile={narrow && navOpen}
          onClose={() => setNavOpen(false)}
          collapsed={!narrow}
          logo={narrow ? <><BrandLogo /><div className="hy-brand">HY2 SCALE</div></> : <BrandLogo size={24} />}
          header={narrow ? identity : undefined}
          footer={<UserMenu side={narrow ? 'top' : 'right'} />}
        />

        {narrow && drawer && <div className="hy-modal-overlay con-veil" onClick={() => setDrawer(false)} />}
        {/* always mounted: the page renders its directory into it */}
        <div className={clsx('con-col', !hasList && 'none', hidden && !narrow && 'hidden', narrow && drawer && 'open')} data-testid="area-column">
          {!narrow && <div className="con-col-bar">{listShown && identity}</div>}
          <aside className="con-panel" ref={setPanel} data-testid="area-panel" />
        </div>

        <div className="con-main">
          {hasList && !narrow && (
            <HoverTip label={t(hidden ? 'nav.showList' : 'nav.hideList')} side="right">
              <button type="button" className="con-col-toggle" aria-label={t(hidden ? 'nav.showList' : 'nav.hideList')}
                aria-expanded={!hidden} onClick={() => setHidden(page, !hidden)} data-testid="col-toggle">
                {hidden ? <IconChevronRight size={14} /> : <IconChevronLeft size={14} />}
              </button>
            </HoverTip>
          )}
          <ContentBar title={t(`nav.${page}`)} listShown={listShown} narrow={narrow} onMenu={() => setNavOpen(true)}
            identity={!listShown && !narrow ? identity : undefined} />
          <div className={clsx('con-content', view === 'topo' && 'full')} ref={content}>
            <div className="page-enter" key={page}>{children}</div>
          </div>
        </div>
      </div>
    </PanelContext.Provider>
  );
}
