import type { TFunction } from 'i18next';
import type { Action, Cond, CondField, End } from '@/api/policy';

/** Client-side id of a new rule (sets get theirs from the node). */
export const newId = () => 'r' + Math.random().toString(36).slice(2, 10);

export type ValueInput = 'text' | 'choice' | 'user';

export interface FieldInfo {
  field: CondField;
  input: ValueInput;
  choices?: string[];
  placeholder?: string;
  /** needs a GeoIP database */
  geo?: boolean;
  /** the forms a value takes, shown on hover: an example and what it means (i18n key) */
  syntax?: { ex: string; key: string }[];
}

const IP_SYNTAX = [
  { ex: '192.0.2.1', key: 'policy.syntax.ipOne' },
  { ex: '192.0.2.0/24', key: 'policy.syntax.ipCidr' },
  { ex: '192.0.2.10-192.0.2.20', key: 'policy.syntax.ipRange' },
  { ex: '2001:db8::/32', key: 'policy.syntax.ipV6' },
];
const PORT_SYNTAX = [
  { ex: '443', key: 'policy.syntax.portOne' },
  { ex: '8000-9000', key: 'policy.syntax.portRange' },
];

export const SOURCE_KINDS = ['local', 'forward', 'socks5', 'http', 'ss', 'trojan', 'hy2', 'ikev2', 'l2tp', 'openvpn', 'wireguard', 'access', 'relay', 'overlay'];

/** Fields of a connection, in the order the editor offers them. */
export const FIELDS: FieldInfo[] = [
  { field: 'src_kind', input: 'choice', choices: SOURCE_KINDS },
  { field: 'user', input: 'user' },
  { field: 'src_node', input: 'text', placeholder: 'node' },
  { field: 'src_ip', input: 'text', placeholder: '192.168.1.0/24', syntax: IP_SYNTAX },
  { field: 'src_port', input: 'text', placeholder: '1024-65535', syntax: PORT_SYNTAX },
  { field: 'in_iface', input: 'text', placeholder: 'eth1' },
  { field: 'src_mac', input: 'text', placeholder: 'aa:bb:cc:dd:ee:ff' },
  { field: 'proto', input: 'choice', choices: ['tcp', 'udp', 'icmp'] },
  { field: 'dst_ip', input: 'text', placeholder: '10.0.0.0/8', syntax: IP_SYNTAX },
  { field: 'dst_port', input: 'text', placeholder: '443, 8000-9000', syntax: PORT_SYNTAX },
  { field: 'dst_domain', input: 'text', placeholder: 'example.com, =exact.com, ~keyword', syntax: [
    { ex: 'example.com', key: 'policy.syntax.domainSuffix' },
    { ex: '=example.com', key: 'policy.syntax.domainExact' },
    { ex: '*.example.com', key: 'policy.syntax.domainSub' },
    { ex: '~example', key: 'policy.syntax.domainKeyword' },
  ] },
  { field: 'dst_geo', input: 'text', placeholder: 'JP, DE', geo: true, syntax: [
    { ex: 'JP', key: 'policy.syntax.country' },
    { ex: 'DE/Bavaria', key: 'policy.syntax.region' },
    { ex: 'DE/Bavaria/Munich', key: 'policy.syntax.city' },
  ] },
  { field: 'dst_asn', input: 'text', placeholder: '13335', geo: true, syntax: [
    { ex: '13335', key: 'policy.syntax.asn' },
    { ex: 'AS13335', key: 'policy.syntax.asnPrefix' },
  ] },
];
export const fieldInfo = (f: CondField) => FIELDS.find((x) => x.field === f)!;

/** Values typed as one line: split on commas, spaces and new lines. */
export const parseValues = (s: string) => s.split(/[\s,]+/).map((v) => v.trim()).filter(Boolean);

/** One-line description of a condition, for lists and collapsed rows. */
export function describeCond(c: Cond | undefined, t: TFunction, names: { cond: Map<string, string>; user: Map<string, string> }): string {
  if (!c) return t('policy.always');
  switch (c.type) {
    case 'all':
    case 'any': {
      if (!c.items.length) return t('policy.always');
      const parts = c.items.map((x) => describeCond(x, t, names));
      return parts.length === 1 ? parts[0] : `(${parts.join(c.type === 'all' ? ` ${t('policy.and')} ` : ` ${t('policy.or')} `)})`;
    }
    case 'not': return `${t('policy.not')} ${describeCond(c.item, t, names)}`;
    case 'ref': return `[${names.cond.get(c.ref) || c.ref}]`;
    case 'match': {
      const vals = c.field === 'user' ? c.values.map((v) => names.user.get(v) || v) : c.field === 'src_kind' ? c.values.map((v) => t(`policy.kind.${v}`)) : c.values;
      const shown = vals.length > 3 ? `${vals.slice(0, 3).join(', ')} +${vals.length - 3}` : vals.join(', ');
      return `${t(`policy.field.${c.field}`)}: ${shown || '—'}`;
    }
  }
}

/** One-line description of an end or a nested flow. */
export function describeTerminal(x: Action, t: TFunction, policies: Map<string, string>): string {
  switch (x.type) {
    case 'result': return t(x.result ? 'policy.result.true' : 'policy.result.false');
    case 'flow': return t('policy.termKind.flow');
    case 'deny': return x.reject ? t('policy.term.reject') : t('policy.term.drop');
    case 'exit': return `${t('policy.term.exit')}: ${x.paths.join(' | ') || '—'}`;
    case 'iface': return `${t('policy.term.iface')}: ${x.iface}${x.src ? ` (${x.src})` : ''}`;
    case 'call': return `${t('policy.term.call')}: ${policies.get(x.policy) || x.policy}`;
    case 'default': return t('policy.term.default');
  }
}

export type SetKind = 'policy' | 'condition';

/** A set's end when its default is not set. */
export const builtinDefault = (k: SetKind): End => (k === 'policy' ? { type: 'default' } : { type: 'result', result: false });

/**
 * The label of a rule position: its name, else "Rule 2.1"; a default end
 * "Otherwise" (a nested flow's: "Rule 2 · Otherwise").
 */
export function ruleLabel(t: TFunction, pos: number[], otherwise: boolean, name?: string): string {
  const n = pos.join('.');
  if (otherwise) return n ? `${t('policy.ruleN', { n })} · ${t('policy.otherwise')}` : t('policy.otherwise');
  return name || t('policy.ruleN', { n: n || '?' });
}
