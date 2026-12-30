import { create } from 'zustand';
import { readStored, writeStored } from '@hy2scale/ui';

// Interfaces: show non-NIC, non-sub-interface links (bridges, veth, lo, …).
const HIDDEN_KEY = 'hy-iface-show-hidden';
interface IfaceOptsState { showHidden: boolean; setShowHidden: (v: boolean) => void }
export const useIfaceOpts = create<IfaceOptsState>((set) => ({
  showHidden: readStored(HIDDEN_KEY) === '1',
  setShowHidden: (v) => {
    writeStored(HIDDEN_KEY, v ? '1' : '0');
    set({ showHidden: v });
  },
}));
