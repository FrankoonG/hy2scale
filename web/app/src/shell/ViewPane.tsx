import { useEffect, useRef, type ReactNode } from 'react';
import clsx from 'clsx';
import type { PageView } from '@/store/pageView';

/** What a page with two forms shows: the other one comes in softly, with the one object selected in view. */
export default function ViewPane({ view, selected, children }: { view: PageView; selected: Set<string>; children: ReactNode }) {
  const first = useRef(view);
  const turned = useRef(false);
  if (view !== first.current) turned.current = true;
  const el = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!turned.current || view === 'canvas' || selected.size !== 1) return;
    el.current?.querySelector(`[data-row-key="${CSS.escape([...selected][0])}"]`)?.scrollIntoView({ block: 'center' });
  }, [view]); // eslint-disable-line react-hooks/exhaustive-deps
  return <div key={view} ref={el} className={clsx('view-pane', view === 'canvas' && 'full', turned.current && 'turned')} data-view={view}>{children}</div>;
}
