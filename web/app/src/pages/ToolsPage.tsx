import { lazy, memo, Suspense, useEffect, useRef, useState } from 'react';
import { useLocation } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { AreaList } from '@/shell/area';
import { ContentActions } from '@/shell/ContentActions';
import { getToolsInfo } from '@/api/tools';
import PingTabView from '@/components/tools/PingTab';
import MtrTabView from '@/components/tools/MtrTab';
import SpeedTabView from '@/components/tools/SpeedTab';
import { HistoryLimit } from '@/components/tools/common';

// xterm.js only loads when the terminal is first opened.
const TerminalTab = lazy(() => import('@/components/tools/TerminalTab'));

// Switching tabs does not render the tabs again: a render while a panel is
// still hidden measured its draggable path rows at zero size, and they then
// flew in from the top-left corner once it showed.
const PingTab = memo(PingTabView);
const MtrTab = memo(MtrTabView);
const SpeedTab = memo(SpeedTabView);

type Key = 'ping' | 'mtr' | 'speed' | 'terminal';
const ORDER: Key[] = ['ping', 'mtr', 'speed', 'terminal'];

/**
 * Tools: network tests run by this node, and a terminal on it. A tab stays
 * mounted once visited, so a running test or a shell survives switching;
 * the panel shown slides in from the side of the one it replaces.
 */
export default function ToolsPage() {
  const { t } = useTranslation();
  const [tab, setTab] = useState<Key>('ping');
  const [seen, setSeen] = useState<Set<Key>>(() => new Set(['ping']));
  // direction of the last switch (none before the first one)
  const dir = useRef<'' | 'in-u' | 'in-d'>('');
  const { data: info } = useQuery({ queryKey: ['toolsInfo'], queryFn: getToolsInfo, staleTime: 60_000 });

  const show = (k: string) => {
    const next = k as Key;
    if (next === tab) return;
    dir.current = ORDER.indexOf(next) > ORDER.indexOf(tab) ? 'in-d' : 'in-u';
    setTab(next);
    setSeen((s) => (s.has(next) ? s : new Set(s).add(next)));
  };
  // another place may ask for one (navigation state { tab })
  const location = useLocation();
  const asked = (location.state as { tab?: string } | null)?.tab;
  useEffect(() => { if (asked && ORDER.includes(asked as Key)) show(asked); }, [location.key]); // eslint-disable-line react-hooks/exhaustive-deps
  const panel = (k: Key, node: React.ReactNode) => seen.has(k) && (
    <div key={k} className={`tool-panel ${tab === k ? dir.current : ''}`} hidden={tab !== k} data-testid={`tool-panel-${k}`}>{node}</div>
  );

  return (
    <div className="hy-page tools-page">
      <AreaList groups={[{ key: 'tools', items: ORDER.map((key) => ({
        key, label: t(`tools.${key}`), active: key === tab, testId: `tab-${key}`, onClick: () => show(key),
      })) }]} />
      {tab !== 'terminal' && <ContentActions><HistoryLimit /></ContentActions>}
      {panel('ping', <PingTab avail={info?.ping} />)}
      {panel('mtr', <MtrTab avail={info?.mtr} />)}
      {panel('speed', <SpeedTab avail={info?.speed} />)}
      {panel('terminal', (
        <Suspense fallback={null}>
          <TerminalTab avail={info?.terminal} active={tab === 'terminal'} />
        </Suspense>
      ))}
    </div>
  );
}
