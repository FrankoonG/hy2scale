import type { Edge, Node } from '@xyflow/react';
import type { Action, Cond, End, Flow, Rule } from '@/api/policy';
import type { SetKind } from '../shared';

/**
 * One set drawn as its decision chain (first match wins):
 *
 *   [entry] ─▶ (rule 1) ─match─▶ end | hand-over | (rule 1.1 …: nested flow)
 *                 │ else
 *              (rule 2) …
 *                 │ else
 *            [otherwise]
 *
 * Nodes are keyed by rule position, so the graph is rebuilt from the set's
 * rules on every edit and never stored. Condition sets a rule references
 * are shared reference nodes on the left; a hand-over to a policy set is a
 * reference node in place of the rule's end. Neither is expanded.
 */

/** Rule position: 0-based indices from the set's flow down nested flows. */
export type Path = number[];

export interface EntryData extends Record<string, unknown> { kind: 'entry'; setKind: SetKind; name: string }
export interface RuleData extends Record<string, unknown> { kind: 'rule'; path: Path; rule: Rule; idx: string }
/** A rule's end (role then) or a flow's otherwise (role default; no end = continue). */
export interface EndData extends Record<string, unknown> { kind: 'end'; role: 'then' | 'default'; path: Path; end?: End }
export interface RefData extends Record<string, unknown> { kind: 'ref'; refKind: 'condition' | 'policy'; id: string; path?: Path }
export type GData = EntryData | RuleData | EndData | RefData;
export type GNode = Node<GData>;

export interface Body { rules: Rule[]; def?: End }

const key = (p: Path) => p.join('.');
export const ruleNode = (p: Path) => `rule:${key(p)}`;
export const thenNode = (p: Path) => `then:${key(p)}`;
export const callNode = (p: Path) => `call:${key(p)}`;
export const defNode = (flow: Path) => `def:${key(flow)}`;
export const condRefNode = (id: string) => `cref:${id}`;
export const ENTRY = 'entry';

/** Condition-set ids a condition references (anywhere in it, once each). */
export function condRefs(c: Cond | undefined, out: string[] = []): string[] {
  if (!c) return out;
  if (c.type === 'ref') { if (!out.includes(c.ref)) out.push(c.ref); }
  else if (c.type === 'not') condRefs(c.item, out);
  else if (c.type === 'all' || c.type === 'any') c.items.forEach((x) => condRefs(x, out));
  return out;
}

const edge = (source: string, sourceHandle: string, target: string, cls: string, targetHandle = 'in'): Edge => ({
  id: `${source}:${sourceHandle}>${target}`, source, sourceHandle, target, targetHandle, className: cls, type: 'smoothstep',
});

/** Nodes (unpositioned) and edges of a set. */
export function build(body: Body, kind: SetKind, name: string): { nodes: GNode[]; edges: Edge[] } {
  const nodes: GNode[] = [];
  const edges: Edge[] = [];
  const pos = { x: 0, y: 0 };
  const crefs = new Set<string>();

  nodes.push({ id: ENTRY, type: 'entry', position: pos, data: { kind: 'entry', setKind: kind, name } });

  // a flow: its rules chained by else, then its otherwise; returns the first node
  const chain = (rules: Rule[], def: End | undefined, flow: Path, top: boolean): string => {
    let first = '';
    let prev = '';
    rules.forEach((r, i) => {
      const p = [...flow, i];
      const id = ruleNode(p);
      nodes.push({ id, type: 'rule', position: pos, data: { kind: 'rule', path: p, rule: r, idx: p.map((n) => n + 1).join('.') } });
      if (prev) edges.push(edge(prev, 'else', id, 'is-else'));
      else first = id;
      prev = id;
      for (const ref of condRefs(r.when)) {
        crefs.add(ref);
        edges.push(edge(condRefNode(ref), 'out', id, 'is-ref', 'cond'));
      }
      const then = r.then;
      if (then.type === 'flow') {
        edges.push(edge(id, 'match', chain(then.rules, then.default, p, false), 'is-match'));
      } else if (then.type === 'call') {
        const c = callNode(p);
        nodes.push({ id: c, type: 'ref', position: pos, data: { kind: 'ref', refKind: 'policy', id: then.policy, path: p } });
        edges.push(edge(id, 'match', c, 'is-call'));
      } else {
        const e = thenNode(p);
        nodes.push({ id: e, type: 'end', position: pos, data: { kind: 'end', role: 'then', path: p, end: then } });
        edges.push(edge(id, 'match', e, 'is-match'));
      }
    });
    // a set always ends (its built-in default when unset); a flow may continue
    const d = defNode(flow);
    nodes.push({ id: d, type: 'end', position: pos, data: { kind: 'end', role: 'default', path: flow, end: def ?? (top ? builtin(kind) : undefined) } });
    if (prev) edges.push(edge(prev, 'else', d, 'is-else'));
    else first = d;
    return first;
  };

  const first = chain(body.rules, body.def, [], true);
  edges.push(edge(ENTRY, 'out', first, 'is-start'));
  for (const id of crefs) nodes.push({ id: condRefNode(id), type: 'ref', position: pos, data: { kind: 'ref', refKind: 'condition', id } });
  return { nodes, edges };
}

const builtin = (k: SetKind): End => (k === 'policy' ? { type: 'default' } : { type: 'result', result: false });

// ---------------------------------------------------------------- edits

const asFlow = (b: Body): Flow => (b.def ? { type: 'flow', rules: b.rules, default: b.def } : { type: 'flow', rules: b.rules });

/** The flow at a position ([] = the set's), or undefined. */
export function flowAt(top: Body, flow: Path): Body | undefined {
  let b: Body = top;
  for (const i of flow) {
    const r = b.rules[i];
    if (!r || r.then.type !== 'flow') return undefined;
    b = { rules: r.then.rules, def: r.then.default };
  }
  return b;
}

/** The set with the flow at a position replaced by fn's result. */
export function mapFlow(top: Body, flow: Path, fn: (b: Body) => Body): Body {
  if (!flow.length) return fn(top);
  const [i, ...rest] = flow;
  const r = top.rules[i];
  if (!r || r.then.type !== 'flow') return top;
  const then = asFlow(mapFlow({ rules: r.then.rules, def: r.then.default }, rest, fn));
  return { rules: top.rules.map((x, j) => (j === i ? { ...x, then } : x)), def: top.def };
}

export const ruleAtPath = (top: Body, p: Path): Rule | undefined => flowAt(top, p.slice(0, -1))?.rules[p[p.length - 1]];

export const updateRule = (top: Body, p: Path, patch: Partial<Rule>): Body =>
  mapFlow(top, p.slice(0, -1), (b) => ({ ...b, rules: b.rules.map((r, j) => (j === p[p.length - 1] ? { ...r, ...patch } : r)) }));

export const setThen = (top: Body, p: Path, then: Action): Body => updateRule(top, p, { then });

/** A flow's otherwise ([] = the set's default). */
export const setDefault = (top: Body, flow: Path, def: End | undefined): Body => mapFlow(top, flow, (b) => ({ ...b, def }));

/** Inserts a rule at index `at` of a flow. */
export const insertRule = (top: Body, flow: Path, at: number, r: Rule): Body =>
  mapFlow(top, flow, (b) => ({ ...b, rules: [...b.rules.slice(0, at), r, ...b.rules.slice(at)] }));

export const removeRule = (top: Body, p: Path): Body =>
  mapFlow(top, p.slice(0, -1), (b) => ({ ...b, rules: b.rules.filter((_, j) => j !== p[p.length - 1]) }));

/** Moves a rule by delta within its flow; null when it cannot move. */
export function moveRule(top: Body, p: Path, delta: number): { body: Body; path: Path } | null {
  const flow = p.slice(0, -1);
  const i = p[p.length - 1];
  const n = flowAt(top, flow)?.rules.length ?? 0;
  const j = i + delta;
  if (j < 0 || j >= n) return null;
  const body = mapFlow(top, flow, (b) => {
    const rules = [...b.rules];
    [rules[i], rules[j]] = [rules[j], rules[i]];
    return { ...b, rules };
  });
  return { body, path: [...flow, j] };
}
