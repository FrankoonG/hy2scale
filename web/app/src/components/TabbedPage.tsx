import { useEffect, useState, type ReactNode } from 'react';
import { useLocation } from 'react-router-dom';
import { TabPanel } from '@hy2scale/ui';
import { AreaList } from '@/shell/area';
import { useLeave } from '@/store/unsaved';

export interface PageTab {
  key: string;
  label: string;
  render: () => ReactNode;
}

/** Sub-pages under one heading. */
export interface PageTabGroup { key: string; label: string; tabs: PageTab[] }

/** A page made of sub-pages, listed in its directory under their headings; panels slide by their order. */
export default function TabbedPage({ groups, initial }: { groups: PageTabGroup[]; initial?: string }) {
  const tabs = groups.flatMap((g) => g.tabs);
  // another page may open a given sub-page (state: { tab })
  const location = useLocation();
  const asked = (location.state as { tab?: string } | null)?.tab;
  const [tab, setTab] = useState(asked ?? initial ?? tabs[0].key);
  useEffect(() => { if (asked) setTab(asked); }, [location.key]); // eslint-disable-line react-hooks/exhaustive-deps
  const leave = useLeave();
  const active = tabs.find((x) => x.key === tab) ?? tabs[0];
  return (
    <div className="hy-page">
      <AreaList groups={groups.map((g) => ({ key: g.key, label: g.label, items: g.tabs.map((x) => ({
        key: x.key, label: x.label, active: x.key === active.key, testId: `tab-${x.key}`, onClick: async () => { if (x.key === active.key || await leave()) setTab(x.key); },
      })) }))} />
      <TabPanel fill axis="y" activeKey={active.key} keys={tabs.map((x) => x.key)}>
        {active.render()}
      </TabPanel>
    </div>
  );
}
