import { create } from 'zustand';
import { readStored, writeStored } from '@hy2scale/ui';

/** The forms a page's objects can take. */
export type PageView = 'canvas' | 'list' | 'cards';

/** Pages with two of them, the first as it opens the first time. The page's title in the content bar is the switch. */
const VIEWS: Record<string, readonly [PageView, PageView]> = {
  nodes: ['canvas', 'list'],
  interfaces: ['canvas', 'list'],
  users: ['list', 'cards'],
  members: ['list', 'cards'],
};

const KEY = 'hy-page-view';
function read(): Record<string, PageView> {
  try { return JSON.parse(readStored(KEY) || '{}') || {}; } catch { return {}; }
}

const useStore = create<{ chosen: Record<string, PageView> }>(() => ({ chosen: read() }));

/** How the page shows its objects, and the other form it has (none: it has one only). */
export function usePageView(page: string): { view: PageView; other?: PageView } {
  const chosen = useStore((s) => s.chosen[page]);
  const two = VIEWS[page];
  if (!two) return { view: 'list' };
  const view = two.includes(chosen) ? chosen : two[0];
  return { view, other: two[0] === view ? two[1] : two[0] };
}

export function setPageView(page: string, view: PageView) {
  const chosen = { ...useStore.getState().chosen, [page]: view };
  writeStored(KEY, JSON.stringify(chosen));
  useStore.setState({ chosen });
}
