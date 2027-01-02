import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import * as api from '@/api';
import { getPolicy } from '@/api/policy';
import type { IfaceEntry, IfaceFamilyKey, InterfacesResponse } from '@/api/types';
import type { NavSelect } from '@/hooks/useNavSelect';
import { groupsOf } from '@/components/policy/groups';
import { useNodeStore } from '@/store/node';
import { directPeers } from '@/utils/peers';

export type IssueLevel = 'red' | 'orange' | 'new';

export interface Issue {
  level: IssueLevel;
  label: string;
  /** what it is about: the names, the reason */
  detail?: string;
  count?: number;
  to: string;
  state?: NavSelect & { tab?: string; settingsTab?: string; openGroup?: string };
  /** one for each thing it is about: a new one makes it news again */
  ids: string[];
}

export const SERVICE_LABEL: Record<string, string> = {
  hy2: 'proxies.hy2', socks5: 'proxies.socks5', http: 'proxies.http', ss: 'proxies.ss', trojan: 'proxies.trojan',
  l2tp: 'proxies.l2tp', ikev2: 'proxies.ikev2', wg: 'proxies.wireguard', openvpn: 'proxies.openvpn',
};
const SERVICES = Object.keys(SERVICE_LABEL);

/** The servers that are on and did not start, with the reason. */
export const useServiceErrors = (enabled = true) =>
  useQuery({ queryKey: ['serviceErrors'], queryFn: api.getServiceErrors, refetchInterval: 15000, retry: false, enabled });

/** The egress interface of a family, and whether it can be used. */
export function egressOf(ifaces: InterfacesResponse | undefined, fam: IfaceFamilyKey) {
  const name = ifaces?.egress?.[fam] || '';
  if (!name) return { name, iface: undefined as IfaceEntry | undefined, ok: true };
  const iface = (ifaces?.interfaces || []).find((x) => x.name === name);
  return { name, iface, ok: !!iface && iface.up && iface.egress_usable?.[fam]?.ok !== false };
}

/** Days until a certificate ends (null: unknown). */
export function certDays(c: api.CertInfo): number | null {
  const ts = Date.parse(c.not_after);
  return Number.isNaN(ts) ? null : Math.floor((ts - Date.now()) / 86400000);
}

/**
 * What is wrong on this node now: the overview's list and the logo's notices.
 * Pages that need the same data fresher poll it themselves (same queries).
 */
export function useIssues(enabled = true): { issues: Issue[]; ready: boolean } {
  const { t } = useTranslation();
  const node = useNodeStore((s) => s.node);
  const topology = useNodeStore((s) => s.topology);
  const slow = { refetchInterval: 60000, enabled };
  const errors = useServiceErrors(enabled);
  const users = useQuery({ queryKey: ['users'], queryFn: api.getUsers, ...slow });
  const certs = useQuery({ queryKey: ['certs'], queryFn: api.getCerts, ...slow });
  const ifaces = useQuery({ queryKey: ['ifaces'], queryFn: api.listInterfaces, ...slow });
  const policy = useQuery({ queryKey: ['policy'], queryFn: getPolicy, retry: false, ...slow });

  const issues = useMemo(() => {
    const out: Issue[] = [];
    const names = (l: { name: string }[]) => l.map((x) => x.name);
    const add = (level: IssueLevel, label: string, kind: string, list: string[], rest: Pick<Issue, 'to' | 'state' | 'detail'>) => {
      if (list.length) out.push({ level, label, count: list.length, ids: list.map((x) => `${kind}:${x}`), ...rest });
    };
    for (const r of node?.rollback_configs || []) {
      out.push({ level: 'orange', label: t('overview.issue.rollbackConfig', { version: r.version, file: r.file }), to: '/settings', state: { settingsTab: 'logs' }, ids: [`rollback:${r.file}`] });
    }
    const peers = directPeers(topology).filter((p) => !p.disabled);
    const off = names(peers.filter((p) => !p.connected)), bad = names(peers.filter((p) => p.bad));
    add('red', t('overview.issue.peersOffline'), 'offline', off, { to: '/nodes', state: { select: off }, detail: off.join(', ') });
    add('orange', t('overview.issue.peersIncompat'), 'incompatible', bad, { to: '/nodes', state: { select: bad }, detail: bad.join(', ') });
    for (const key of SERVICES) {
      const reason = errors.data?.[key];
      if (reason) out.push({ level: 'red', label: t('overview.issue.serviceDown', { name: t(SERVICE_LABEL[key]) }), detail: reason, to: '/proxies', state: { tab: key }, ids: [`service:${key}`] });
    }
    for (const g of groupsOf(policy.data, t)) {
      if (g.unusable && !g.keep_running) out.push({ level: 'red', label: t('overview.issue.ruleGroup', { name: g.name }), to: '/rules', state: { openGroup: g.id }, ids: [`group:${g.id}`] });
    }
    for (const [fam, label] of [['ipv4', 'IPv4'], ['ipv6', 'IPv6']] as const) {
      const e = egressOf(ifaces.data, fam);
      if (!e.ok) out.push({ level: 'orange', label: t('overview.issue.egress', { fam: label }), detail: e.name, to: '/interfaces', state: { select: e.name }, ids: [`egress:${fam}:${e.name}`] });
    }
    const dated = (certs.data || []).map((c) => ({ c, days: certDays(c) }));
    const expired = dated.filter((x) => x.days !== null && x.days < 0).map((x) => x.c);
    const expiring = dated.filter((x) => x.days !== null && x.days >= 0 && x.days <= 30).map((x) => x.c);
    const ids = (l: api.CertInfo[]) => l.map((c) => c.id);
    add('red', t('overview.issue.certsExpired'), 'expired', ids(expired), { to: '/settings', state: { settingsTab: 'tls', select: ids(expired) }, detail: names(expired).join(', ') });
    add('orange', t('overview.issue.certsExpiring'), 'expiring', ids(expiring), { to: '/settings', state: { settingsTab: 'tls', select: ids(expiring) }, detail: names(expiring).join(', ') });
    const over = (users.data || []).filter((u) => u.enabled && u.traffic_limit > 0 && u.traffic_used >= u.traffic_limit);
    add('orange', t('overview.issue.usersOverQuota'), 'quota', over.map((u) => u.id), { to: '/users', state: { select: over.map((u) => u.id) }, detail: over.map((u) => u.username).join(', ') });
    return out;
  }, [t, node?.rollback_configs, topology, errors.data, users.data, certs.data, ifaces.data, policy.data]);

  const ready = enabled && !!node && topology.length > 0 && ![errors, users, certs, ifaces, policy].some((q) => q.isPending);
  return { issues, ready };
}
