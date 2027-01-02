import { create } from 'zustand';
import type { IssueLevel } from '@/hooks/useIssues';

/** The mark on the logo (and on the button that opens the rail's drawer). */
export interface NoticeMark { level: IssueLevel; /** not looked at yet */ fresh: boolean }

export const useNoticeMark = create<{ mark: NoticeMark | null; set: (m: NoticeMark | null) => void }>((set) => ({
  mark: null,
  set: (mark) => set((s) => (s.mark?.level === mark?.level && s.mark?.fresh === mark?.fresh ? s : { mark })),
}));
