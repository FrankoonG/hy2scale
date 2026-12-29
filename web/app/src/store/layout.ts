import { create } from 'zustand';
import { readStored, writeStored } from '@hy2scale/ui';

/** The page's own directory names the item shown, for the path in the content bar. */
interface Crumbs {
  count?: number;
  current?: string;
  /** the object the shown one belongs to */
  parent?: string;
  set: (c: { count?: number; current?: string; parent?: string } | null) => void;
}
export const useCrumbs = create<Crumbs>((set) => ({
  set: (c) => set({ count: c?.count, current: c?.current, parent: c?.parent }),
}));

// The directory column, hidden or shown per page and remembered.
const COL_KEY = 'hy-col-hidden';
function readCols(): Record<string, boolean> {
  try { return JSON.parse(readStored(COL_KEY) || '{}') || {}; } catch { return {}; }
}

interface Column {
  hidden: Record<string, boolean>;
  setHidden: (page: string, hidden: boolean) => void;
  /** pages with a directory mounted now (0: the column is not there) */
  lists: number;
  /** narrow screens: the directory is a drawer, open or not */
  drawer: boolean;
  setDrawer: (open: boolean) => void;
}
export const useColumn = create<Column>((set, get) => ({
  hidden: readCols(),
  setHidden: (page, hidden) => {
    const next = { ...get().hidden, [page]: hidden };
    writeStored(COL_KEY, JSON.stringify(next));
    set({ hidden: next });
  },
  lists: 0,
  drawer: false,
  setDrawer: (drawer) => set({ drawer }),
}));

/** The content bar's place for the content's own actions. */
export const useContentBar = create<{ el: HTMLElement | null; set: (el: HTMLElement | null) => void }>((set) => ({
  el: null,
  set: (el) => set({ el }),
}));
