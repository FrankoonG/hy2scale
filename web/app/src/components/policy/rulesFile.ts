// Rules as a file: every rule group's condition and policy sets in one YAML
// document, the default group's at the top level. Sets reference each other
// by name (within their group) and users by username, so a file moves
// between nodes. Loaded on demand (with the YAML parser).
import { parse, stringify } from 'yaml';
import { DEFAULT_GROUP, NO_GROUP, type Action, type Cond, type End, type PolicyConfig, type PolicySet, type Rule, type RuleGroup } from '@/api/policy';
import { newId } from './shared';

export interface FileSet { name: string; rules: Rule[]; default?: End }
/** A group's sets; `direct`: its primary set's name. */
export interface FileRules { direct?: string; conditions: FileSet[]; policies: FileSet[] }
/** `direct_group`: the group direct traffic enters, by name (NO_GROUP: none; left out: the default one). */
export interface RulesFile extends FileRules { version: 1; direct_group?: string; groups: (FileRules & { name: string })[] }

type Names = { cond: (v: string) => string | undefined; policy: (v: string) => string | undefined; user: (v: string) => string };

function mapCond(c: Cond, n: Names, miss: string[]): Cond {
  switch (c.type) {
    case 'ref': { const r = n.cond(c.ref); if (r === undefined) miss.push(c.ref); return { type: 'ref', ref: r ?? c.ref }; }
    case 'not': return { type: 'not', item: mapCond(c.item, n, miss) };
    case 'all':
    case 'any': return { type: c.type, items: c.items.map((x) => mapCond(x, n, miss)) };
    case 'match': return c.field === 'user' ? { ...c, values: c.values.map(n.user) } : c;
  }
}
function mapEnd<T extends Action>(a: T, n: Names, miss: string[]): T {
  if (a.type === 'call') {
    const p = n.policy(a.policy);
    if (p === undefined) miss.push(a.policy);
    return { type: 'call', policy: p ?? a.policy } as T;
  }
  if (a.type === 'flow') return { ...a, rules: mapRules(a.rules, n, miss), ...(a.default ? { default: mapEnd(a.default, n, miss) } : {}) };
  return a;
}
function mapRules(rules: Rule[], n: Names, miss: string[]): Rule[] {
  return rules.map((r) => {
    const out: Rule = { id: r.id, enabled: r.enabled, then: mapEnd(r.then, n, miss) };
    if (r.name) out.name = r.name;
    if (r.when) out.when = mapCond(r.when, n, miss);
    return out;
  });
}
const setOf = (s: PolicySet, n: Names): FileSet => {
  const out: FileSet = { name: s.name, rules: mapRules(s.rules, n, []) };
  if (s.default) out.default = mapEnd(s.default, n, []);
  return out;
};
// `enabled` only when false, as in the set dialog's config tab
const lean = (rules: Rule[]): unknown[] => rules.map(({ id, name, enabled, when, then }) => ({
  id, ...(name ? { name } : {}), ...(enabled ? {} : { enabled: false }), ...(when ? { when } : {}),
  then: then.type === 'flow' ? { ...then, rules: lean(then.rules) } : then,
}));

/** The node's rules as file text. */
export function exportRules(cfg: PolicyConfig, users: { id: string; username: string }[]): string {
  const user = new Map(users.map((u) => [u.id, u.username]));
  const rulesOf = (g: Pick<RuleGroup, 'direct' | 'conditions' | 'policies'>) => {
    const cond = new Map(g.conditions.map((s) => [s.id, s.name]));
    const pol = new Map(g.policies.map((s) => [s.id, s.name]));
    const n: Names = { cond: (v) => cond.get(v) ?? v, policy: (v) => pol.get(v) ?? v, user: (v) => user.get(v) ?? v };
    const sets = (list: PolicySet[]) => list.map((s) => setOf(s, n)).map((s) => ({ ...s, rules: lean(s.rules) }));
    return { ...(pol.has(g.direct) ? { direct: pol.get(g.direct) } : {}), conditions: sets(g.conditions), policies: sets(g.policies) };
  };
  const into = cfg.direct_group;
  return stringify({
    version: 1,
    ...(into === DEFAULT_GROUP ? {} : { direct_group: into === NO_GROUP ? NO_GROUP : cfg.groups.find((g) => g.id === into)?.name }),
    ...rulesOf(cfg),
    ...(cfg.groups.length ? { groups: cfg.groups.map((g) => ({ name: g.name, ...rulesOf(g) })) } : {}),
  }, { lineWidth: 0 });
}

const asRules = (v: unknown): Rule[] => (Array.isArray(v) ? v : []).map((r: any) => ({
  ...r, id: r?.id ? String(r.id) : newId(), enabled: r?.enabled !== false,
  ...(r?.then?.type === 'flow' ? { then: { ...r.then, rules: asRules(r.then.rules) } } : {}),
}));

/** Parses file text; throws with a message on a malformed file. */
export function parseRules(text: string): RulesFile {
  const doc = parse(text) as any;
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw new Error('not a rules file');
  const sets = (v: unknown, key: string): FileSet[] => {
    if (v === undefined || v === null) return [];
    if (!Array.isArray(v)) throw new Error(`${key}: expected a list`);
    return v.map((s: any, i) => {
      const name = typeof s?.name === 'string' ? s.name.trim() : '';
      if (!name) throw new Error(`${key}[${i}]: name required`);
      return { name, rules: asRules(s.rules), ...(s.default ? { default: s.default as End } : {}) };
    });
  };
  const word = (v: unknown) => (typeof v === 'string' ? v.trim() : '') || undefined;
  const rulesOf = (d: any, at: string): FileRules => ({ direct: word(d.direct), conditions: sets(d.conditions, `${at}conditions`), policies: sets(d.policies, `${at}policies`) });
  const top = rulesOf(doc, '');
  if (doc.groups != null && !Array.isArray(doc.groups)) throw new Error('groups: expected a list');
  const groups = ((doc.groups ?? []) as any[]).map((g, i) => {
    const name = word(g?.name);
    if (!name) throw new Error(`groups[${i}]: name required`);
    return { name, ...rulesOf(g, `groups[${i}].`) };
  });
  if (!groups.length && !top.conditions.length && !top.policies.length) throw new Error('no sets');
  return { version: 1, direct_group: word(doc.direct_group), ...top, groups };
}

/** A file set's body with names resolved to this node's ids; `missing` lists unknown set names. */
export function resolveSet(s: FileSet, ids: { cond: Map<string, string>; policy: Map<string, string>; user: Map<string, string> }) {
  const missing: string[] = [];
  const n: Names = { cond: (v) => ids.cond.get(v), policy: (v) => ids.policy.get(v), user: (v) => ids.user.get(v) ?? v };
  const rules = mapRules(s.rules, n, missing);
  const end = s.default && mapEnd(s.default, n, missing);
  return { rules, default: end, missing: [...new Set(missing)] };
}
