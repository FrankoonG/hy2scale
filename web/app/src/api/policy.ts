import { api } from './client';
import type { QualityTuning } from './types';

/** Condition sets / policy sets / rule groups / direct entry (docs/v1.4.0-policy.md, docs/rule-groups-design.md). */

/** The id of the group whose rules are the document's top level. */
export const DEFAULT_GROUP = '_default';
/** As the direct entry's group: none, the default route. */
export const NO_GROUP = '_none';

export type CondField =
  | 'src_kind' | 'user' | 'src_node' | 'src_ip' | 'src_port' | 'in_iface' | 'src_mac'
  | 'proto' | 'dst_ip' | 'dst_port' | 'dst_domain' | 'dst_geo' | 'dst_asn';

export type Cond =
  | { type: 'all' | 'any'; items: Cond[] }
  | { type: 'not'; item: Cond }
  | { type: 'ref'; ref: string }
  | { type: 'match'; field: CondField; values: string[] };

export type Terminal =
  | { type: 'deny'; reject?: boolean }
  | { type: 'exit'; paths: string[]; mode?: '' | 'quality' | 'aggregate'; quality?: QualityTuning; exit_iface?: string; expand?: boolean }
  | { type: 'iface'; iface: string; src?: string }
  | { type: 'call'; policy: string }
  | { type: 'default' };

/** An end: policy sets end in a terminal, condition sets in a result. */
export type End = Terminal | { type: 'result'; result: boolean };
/** A nested flow: rules like a set's; no default = continue with the next outer rule. */
export interface Flow { type: 'flow'; rules: Rule[]; default?: End }
export type Action = End | Flow;

export interface Rule { id: string; name?: string; enabled: boolean; when?: Cond; then: Action }
export type CondRule = Rule;
export type PolicyRule = Rule;

export interface SetRef { kind: 'user' | 'proxy' | 'wireguard' | 'vpn' | 'policy' | 'condition' | 'direct'; id: string; name: string }
/** Condition sets and policy sets are the same flow; only their ends differ. */
export interface PolicySet { id: string; name: string; rules: Rule[]; default?: End; refs?: SetRef[]; warnings?: string[]; issue?: SetIssue }
export type ConditionSet = PolicySet;

/** Why a set cannot be used: nested past the limit, calling itself, or using such a set (the chain: set ids from this one). */
export interface SetIssue { reason: 'depth' | 'cycle' | 'uses'; chain: string[] }

/** A rule group: sets of its own and its primary policy set, where it starts. */
export interface RuleGroup {
  id: string;
  name: string;
  direct: string;
  conditions: ConditionSet[];
  policies: PolicySet[];
  /** what enters it */
  refs?: SetRef[];
  /** its primary set cannot be used: what enters is rejected... */
  unusable?: boolean;
  /** ...or, with rules from before the check, goes on until they are changed */
  keep_running?: boolean;
}

export type OnStop = 'open' | 'block';
export interface SystemLocal { enabled: boolean; dns: boolean; on_stop: OnStop }
export interface SystemForward { enabled: boolean; interfaces: string[]; sources: string[]; dns: boolean; on_stop: OnStop }
export interface PolicySystem { local: SystemLocal; forward: SystemForward; local_nets?: boolean }

export interface PolicyConfig {
  max_depth: number;
  direct: string;
  system: PolicySystem;
  conditions: ConditionSet[];
  policies: PolicySet[];
  refs?: SetRef[];
  unusable?: boolean;
  keep_running?: boolean;
  /** the groups besides the default one */
  groups: RuleGroup[];
  /** the group direct traffic enters: DEFAULT_GROUP, a group's id or NO_GROUP */
  direct_group: string;
  migrated_notice?: boolean;
}

export interface Avail { available: boolean; reason?: string }
export interface PolicyCapabilities {
  system: { local: Avail; forward: Avail & { ip_forward?: boolean } };
  heartbeat: Avail; iface_terminal: Avail; geoip: boolean; dns_proxy: Avail;
}
export interface PolicyIface { name: string; type: string; addrs: string[]; up: boolean; members?: string[] }
export interface PolicyStatus {
  local: { active: boolean; error?: string };
  forward: { active: boolean; error?: string };
  heartbeat?: { ok: boolean; last?: string };
}

export interface PolicyTestRequest {
  /** "direct" or a group's id; without: by the source */
  start?: string;
  source: { kind: string; user?: string; ip?: string; port?: number; iface?: string; mac?: string; node?: string };
  dest: { host?: string; ip?: string; port: number; proto: 'tcp' | 'udp' };
}
export interface PolicyTestResult {
  chain: { policy: string; policy_name: string; rule: string; rule_name?: string; path: number[]; otherwise?: boolean; depth: number }[];
  terminal: Terminal;
  reason?: string;
  group?: string;
  fields?: Record<string, string>;
}

/** 400 body of a rejected set: the message and where in the set. */
export class PolicyValidationError extends Error {
  constructor(message: string, public path?: string, public refs?: SetRef[]) { super(message); }
}

async function send<T>(path: string, method: string, body?: unknown): Promise<T> {
  try {
    return await api<T>(path, { method, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch (e: any) {
    // The API error carries the response text; validation answers JSON.
    try {
      const j = JSON.parse(e.message);
      throw new PolicyValidationError(j.error || e.message, j.path, j.refs);
    } catch (pe) {
      if (pe instanceof PolicyValidationError) throw pe;
      throw e;
    }
  }
}

export const getPolicy = () => api<PolicyConfig>('/policy');
export const updatePolicySettings = (data: Partial<Pick<PolicyConfig, 'max_depth' | 'direct_group' | 'system'>>) =>
  send<PolicyConfig>('/policy/settings', 'PUT', data);
export const dismissPolicyNotice = () => send('/policy/notice/dismiss', 'POST');

/** A set's route in a group. */
const setPath = (kind: 'conditions' | 'policies', group: string, id?: string) =>
  `/policy/${kind}${id ? `/${encodeURIComponent(id)}` : ''}?group=${encodeURIComponent(group)}`;

export const createCondition = (group: string, s: Omit<ConditionSet, 'id' | 'refs'>) => send<ConditionSet>(setPath('conditions', group), 'POST', s);
export const updateCondition = (group: string, s: ConditionSet) => send<ConditionSet>(setPath('conditions', group, s.id), 'PUT', s);
export const deleteCondition = (group: string, id: string) => send(setPath('conditions', group, id), 'DELETE');

export const createPolicySet = (group: string, s: Omit<PolicySet, 'id' | 'refs' | 'warnings'>) => send<PolicySet>(setPath('policies', group), 'POST', s);
export const updatePolicySet = (group: string, s: PolicySet) => send<PolicySet>(setPath('policies', group, s.id), 'PUT', s);
export const deletePolicySet = (group: string, id: string) => send(setPath('policies', group, id), 'DELETE');

export const createGroup = (name: string) => send<RuleGroup>('/policy/groups', 'POST', { name });
/** Its name, or its primary set (of the default group too). */
export const updateGroup = (id: string, ch: { name?: string; direct?: string }) => send<RuleGroup>(`/policy/groups/${encodeURIComponent(id)}`, 'PUT', ch);
export const deleteGroup = (id: string) => send(`/policy/groups/${encodeURIComponent(id)}`, 'DELETE');

export const getPolicyCapabilities = () => api<PolicyCapabilities>('/policy/capabilities');
export const getPolicyInterfaces = () => api<PolicyIface[]>('/policy/interfaces');
export const getPolicyStatus = () => api<PolicyStatus>('/policy/status');
export const testPolicy = (req: PolicyTestRequest) => send<PolicyTestResult>('/policy/test', 'POST', req);
