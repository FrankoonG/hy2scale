import type { SelectOption } from '@hy2scale/ui';

/** An interface in a choice tree: its addresses, then its child interfaces. */
export interface IfaceNode {
  name: string;
  addrs: string[];
  children: IfaceNode[];
}

/**
 * Select options for an interface tree: "auto" (value ''), each interface
 * (value its name) with its addresses (value "name/addr") and its child
 * interfaces under it, drawn as a tree in the list. The text shown once
 * chosen stays plain ("eth0.10 · 10.0.10.2"). A saved choice the tree does
 * not have (an interface gone) stays listed so it is not silently dropped.
 */
export function ifaceTreeOptions(roots: IfaceNode[], autoLabel: string, current = ''): SelectOption[] {
  const out: SelectOption[] = [];
  if (autoLabel) out.push({ value: '', label: autoLabel });
  // guides: per ancestor level below the top, whether its line continues
  const walk = (n: IfaceNode, depth: number, last: boolean, guides: boolean[]) => {
    out.push({ value: n.name, label: n.name, tree: depth ? { depth, last, guides } : undefined });
    const kids = [
      ...n.addrs.map((a) => ({ addr: a })),
      ...n.children.map((c) => ({ child: c })),
    ];
    const below = depth ? [...guides, !last] : guides;
    kids.forEach((k, i) => {
      const isLast = i === kids.length - 1;
      if ('addr' in k) {
        out.push({ value: `${n.name}/${k.addr}`, label: k.addr, selectedLabel: `${n.name} · ${k.addr}`,
          tree: { depth: depth + 1, last: isLast, guides: below } });
      } else {
        walk(k.child, depth + 1, isLast, below);
      }
    });
  };
  roots.forEach((r) => walk(r, 0, true, []));
  if (current && !out.some((o) => o.value === current)) {
    out.push({ value: current, label: current.replace('/', ' · ') });
  }
  return out;
}
