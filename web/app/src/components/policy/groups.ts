// Rule groups: blocks of policy and condition sets of their own. The default
// group is the top level of the policy document, shaped here like the others.
import type { TFunction } from 'i18next';
import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { DEFAULT_GROUP, NO_GROUP, getPolicy, type PolicyConfig, type RuleGroup, type SetIssue } from '@/api/policy';

/** Every group, the default one first. */
export function groupsOf(cfg: PolicyConfig | undefined, t: TFunction): RuleGroup[] {
  if (!cfg) return [];
  const { direct, conditions, policies, refs, unusable, keep_running } = cfg;
  return [{ id: DEFAULT_GROUP, name: t('policy.group.default'), direct, conditions, policies, refs, unusable, keep_running }, ...cfg.groups];
}

/** The document with a group's rules in the place of the default group's. */
export function scoped(cfg: PolicyConfig, id: string): PolicyConfig {
  const g = id === DEFAULT_GROUP ? undefined : cfg.groups.find((x) => x.id === id);
  return g ? { ...cfg, direct: g.direct, conditions: g.conditions, policies: g.policies } : cfg;
}

export const primaryOf = (g: RuleGroup) => g.policies.find((p) => p.id === g.direct);

/** A group in a list to choose from: its name, and its primary set's when that says more. */
export function groupChoice(g: RuleGroup): string {
  const p = primaryOf(g)?.name;
  return p && p !== g.name ? `${g.name} · ${p}` : g.name;
}

/** Where direct traffic goes, in words. */
export function directName(cfg: PolicyConfig, t: TFunction): string {
  const g = cfg.direct_group === NO_GROUP ? undefined : groupsOf(cfg, t).find((x) => x.id === cfg.direct_group);
  return g && primaryOf(g) ? groupChoice(g) : t('policy.term.default');
}

/** Why a set cannot be used, in words. */
export function issueText(t: TFunction, issue: SetIssue, cfg: Pick<PolicyConfig, 'conditions' | 'policies' | 'max_depth'>): string {
  const names = new Map([...cfg.policies, ...cfg.conditions].map((s) => [s.id, s.name]));
  const name = (id: string) => names.get(id) ?? id;
  const chain = issue.chain.map(name).join(' › ');
  if (issue.reason === 'depth') return t('policy.unusable.depth', { max: cfg.max_depth, chain });
  if (issue.reason === 'cycle') return t('policy.unusable.cycle', { chain });
  return t('policy.unusable.uses', { name: name(issue.chain[1]) });
}

/** The node's rule groups, for whatever chooses or names one. */
export function useRuleGroups(): RuleGroup[] {
  const { t } = useTranslation();
  const { data } = useQuery({ queryKey: ['policy'], queryFn: getPolicy, retry: false });
  return useMemo(() => groupsOf(data, t), [data, t]);
}

/** The groups to choose from: those with a primary set, and the one chosen (even if removed since). */
export function groupOptions(groups: RuleGroup[], cur: string): { value: string; label: string }[] {
  const out = groups.filter((g) => primaryOf(g) || g.id === cur).map((g) => ({ value: g.id, label: groupChoice(g) }));
  return cur && !out.some((o) => o.value === cur) ? [...out, { value: cur, label: cur }] : out;
}
