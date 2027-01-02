import type { TopologyNode } from '@/api';

export interface PeerRow {
  name: string;
  connected: boolean;
  disabled: boolean;
  inbound: boolean;
  outbound: boolean;
  latency: number;
  tx: number;
  rx: number;
  bad: boolean; // incompatible / conflict / unsupported
}

/** The direct peers, each once: what the two directions of a link tell, together. */
export function directPeers(topology: TopologyNode[]): PeerRow[] {
  const m = new Map<string, PeerRow>();
  const add = (n: TopologyNode, dir: 'in' | 'out') => {
    const cur = m.get(n.name);
    const bad = !!(n.incompatible || n.conflict || n.unsupported);
    if (!cur) {
      m.set(n.name, {
        name: n.name, connected: n.connected, disabled: n.disabled,
        inbound: dir === 'in', outbound: dir === 'out',
        latency: n.latency_ms, tx: n.tx_rate || 0, rx: n.rx_rate || 0, bad,
      });
      return;
    }
    cur.inbound ||= dir === 'in';
    cur.outbound ||= dir === 'out';
    cur.connected ||= n.connected;
    cur.bad ||= bad;
    cur.tx += n.tx_rate || 0;
    cur.rx += n.rx_rate || 0;
    if (n.latency_ms > 0 && (cur.latency <= 0 || n.latency_ms < cur.latency)) cur.latency = n.latency_ms;
  };
  for (const n of topology) {
    if (n.is_self) (n.children || []).forEach((c) => add(c, 'in'));
    else add(n, 'out');
  }
  return [...m.values()];
}
