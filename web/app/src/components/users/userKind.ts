import type { RuleGroup } from '@/api/policy';
import type { UserConfig, UserKind } from '@/api/types';

/** The user's exit kind (group when unset). */
export const userKind = (u: Pick<UserConfig, 'exit_kind'>): UserKind =>
  (u.exit_kind === 'policy' || u.exit_kind === 'access' ? u.exit_kind : 'group');

/** i18n key of each kind's name. */
export const KIND_LABEL: Record<UserKind, string> = {
  group: 'policy.exitGroup',
  policy: 'policy.group.kind',
  access: 'users.nodeAccess',
};

/** A policy-kind user's rows with the rule group each enters here (id and name; '' = off here). */
export function rowGroups(u: UserConfig, groups: RuleGroup[]): { id: string; policy: string; name: string }[] {
  return (u.rows || []).map((r) => {
    const policy = u.row_policy?.[r.id] || '';
    return { id: r.id, policy, name: policy ? groups.find((g) => g.id === policy)?.name || policy : '' };
  });
}
