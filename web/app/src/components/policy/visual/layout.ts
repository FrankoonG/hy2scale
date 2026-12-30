import type { Edge } from '@xyflow/react';
import type { GNode } from './model';

/** Node sizes the layout assumes (policy-visual.css keeps them). */
export const SIZE = {
  entry: { w: 220, h: 52 },
  rule: { w: 250, h: 62 },
  end: { w: 230, h: 38 },
  ref: { w: 230, h: 44 },
};

const GX = 72;   // rule → its end / nested flow
const GY = 34;   // between rungs (room for the else label)
const REF_GAP = 12;

type Pos = { x: number; y: number };

/**
 * Top-down positions: the set's chain in one column under the entry, each
 * rule's end (or nested flow, itself a chain) to its right, referenced
 * condition sets in a lane on the left beside the rules that use them.
 */
export function autoLayout(nodes: GNode[], edges: Edge[]): Map<string, Pos> {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const out = new Map<string, string>();
  for (const e of edges) out.set(`${e.source}:${e.sourceHandle}`, e.target);
  const next = (id: string, h: string) => out.get(`${id}:${h}`);
  const pos = new Map<string, Pos>();

  // one chain from its first node; returns its bottom
  const ladder = (start: string | undefined, x: number, y: number): number => {
    let cur = start;
    let bottom = y;
    while (cur && !pos.has(cur)) {
      const n = byId.get(cur);
      if (!n) break;
      if (n.data.kind !== 'rule') { // the flow's otherwise
        pos.set(cur, { x: x + (SIZE.rule.w - SIZE.end.w) / 2, y });
        return y + SIZE.end.h;
      }
      pos.set(cur, { x, y });
      let below = y + SIZE.rule.h;
      const m = next(cur, 'match');
      const t = m ? byId.get(m) : undefined;
      if (t?.data.kind === 'rule' || (t?.data.kind === 'end' && t.data.role === 'default')) {
        below = Math.max(below, ladder(t.id, x + SIZE.rule.w + GX, y + SIZE.rule.h / 2 + GY / 2));
      } else if (t) {
        const h = t.data.kind === 'ref' ? SIZE.ref.h : SIZE.end.h;
        pos.set(t.id, { x: x + SIZE.rule.w + GX, y: y + (SIZE.rule.h - h) / 2 });
      }
      bottom = below;
      y = below + GY;
      cur = next(cur, 'else');
    }
    return bottom;
  };

  pos.set('entry', { x: (SIZE.rule.w - SIZE.entry.w) / 2, y: 0 });
  ladder(next('entry', 'out'), 0, SIZE.entry.h + GY);

  // condition sets: left lane, near the mean of the rules using them
  const refs = nodes.filter((n) => n.data.kind === 'ref' && !pos.has(n.id)).map((n) => {
    const ys = edges.filter((e) => e.source === n.id).map((e) => pos.get(e.target)?.y).filter((y): y is number => y !== undefined);
    return { id: n.id, y: ys.length ? ys.reduce((a, b) => a + b, 0) / ys.length + (SIZE.rule.h - SIZE.ref.h) / 2 : 0 };
  }).sort((a, b) => a.y - b.y);
  let ry = -1e9;
  for (const r of refs) {
    const y = Math.max(ry, r.y);
    pos.set(r.id, { x: -SIZE.ref.w - GX - 20, y });
    ry = y + SIZE.ref.h + REF_GAP;
  }

  // anything not reached (should not happen): below everything
  let by = Math.max(0, ...[...pos.values()].map((p) => p.y)) + 120;
  for (const n of nodes) {
    if (pos.has(n.id)) continue;
    pos.set(n.id, { x: 0, y: by });
    by += 70;
  }
  return pos;
}
