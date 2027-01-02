import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  Badge, IconButton, IconCircleAlert, IconConditionSet, IconFolderOpen, IconList, IconPencil, IconPlay, IconPlus, IconPolicySet, IconTrash, IconZap, RowActions,
  useConfirm, useModalState, useToast, type RowAction,
} from '@hy2scale/ui';
import {
  DEFAULT_GROUP, deleteGroup, dismissPolicyNotice, getPolicy, PolicyValidationError, updatePolicySettings, type PolicySet, type RuleGroup,
} from '@/api/policy';
import { LiveExitPopover } from '@/components/LiveExitPopover';
import TopBanner from '@/components/TopBanner';
import DirectPane from '@/components/policy/DirectPane';
import GroupModal from '@/components/policy/GroupModal';
import { groupsOf, issueText, scoped } from '@/components/policy/groups';
import { RefsBadge, refsList } from '@/components/policy/RefsLine';
import { useRulesImportExport } from '@/components/policy/RulesImportExport';
import SetPane, { type SetView } from '@/components/policy/SetPane';
import TestPane from '@/components/policy/TestPane';
import type { SetKind } from '@/components/policy/shared';
import { AreaList, type AreaGroup, type AreaItem } from '@/shell/area';
import { usePageActions } from '@/store/barActions';
import { useLeave } from '@/store/unsaved';

/** What the content shows: the dry run (starting in a group), the direct entry, or a set of a group (no id: a new one). */
type Pick = { kind: 'test'; group?: string } | { kind: 'direct' } | { kind: SetKind; id: string | null; group: string };

const listOf = (g: RuleGroup | undefined, kind: SetKind) => (kind === 'policy' ? g?.policies : g?.conditions) || [];

/**
 * Rules: the directory lists the rule groups, each with its policy sets
 * (where connections go, or whether they may) and condition sets (reusable
 * true / false); the page edits the one picked. What enters a group starts
 * at its primary policy set.
 */
export default function RulesPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const toast = useToast();
  const confirm = useConfirm();
  const { data: cfg } = useQuery({ queryKey: ['policy'], queryFn: getPolicy });
  const groups = groupsOf(cfg, t);
  const io = useRulesImportExport(cfg);
  const leave = useLeave();
  const naming = useModalState<RuleGroup | null>();
  // `turn` changes with every opening: an editor starts from what the node has
  const [{ pick, turn, view }, setState] = useState<{ pick: Pick; turn: number; view?: SetView }>({ pick: { kind: 'test' }, turn: 0 });
  const open = (next: Pick, view?: SetView) => setState((s) => ({ pick: next, turn: s.turn + 1, view }));
  const choose = async (next: Pick) => {
    if (JSON.stringify(next) !== JSON.stringify(pick) && await leave()) open(next);
  };

  const at = 'id' in pick ? pick : null;
  const set = at?.id ? listOf(groups.find((g) => g.id === at.group), at.kind).find((s) => s.id === at.id) ?? null : null;
  const gone = !!cfg && !!at && (at.id ? !set : !groups.some((g) => g.id === at.group));
  useEffect(() => { if (gone) open({ kind: 'test' }); }, [gone]);

  // Other pages and the search may open a group's set (state: { openGroup,
  // openSet }; a group alone: its primary set); taken once.
  const location = useLocation();
  const navigate = useNavigate();
  const { openGroup, openSet } = (location.state ?? {}) as { openGroup?: string; openSet?: string };
  useEffect(() => {
    if (!openGroup || !cfg) return;
    const g = groups.find((x) => x.id === openGroup);
    const id = openSet || g?.direct || g?.policies[0]?.id;
    const kind = (['policy', 'condition'] as const).find((k) => listOf(g, k).some((s) => s.id === id));
    if (g) open(kind ? { kind, id: id!, group: g.id } : { kind: 'policy', id: null, group: g.id });
    navigate(location.pathname, { replace: true, state: null });
  }, [openGroup, openSet, cfg]); // eslint-disable-line react-hooks/exhaustive-deps

  const refresh = () => qc.invalidateQueries({ queryKey: ['policy'] });
  const dismiss = async () => {
    await dismissPolicyNotice().catch(() => {});
    refresh();
  };
  const useForDirect = async (g: RuleGroup) => {
    try {
      await updatePolicySettings({ direct_group: g.id });
      await refresh();
      toast.success(t('policy.saved'));
    } catch (e: any) {
      toast.error(String(e?.message || e));
    }
  };
  const remove = async (g: RuleGroup) => {
    if (!await confirm({ title: t('app.delete'), message: t('policy.group.deleteConfirm', { name: g.name }), danger: true, confirmText: t('app.delete') })) return;
    try {
      await deleteGroup(g.id);
      await refresh();
    } catch (e: any) {
      const refs = e instanceof PolicyValidationError && e.refs?.length ? refsList(e.refs, t) : '';
      toast.error(refs ? t('policy.inUse', { refs }) : String(e?.message || e));
    }
  };

  usePageActions('rules', [
    { key: 'policy', icon: <IconPlus />, label: t('policy.newPolicy'), testId: 'rules-new-policy', onClick: () => choose({ kind: 'policy', id: null, group: DEFAULT_GROUP }) },
    { key: 'condition', icon: <IconConditionSet />, label: t('policy.newCondition'), testId: 'rules-new-condition', onClick: () => choose({ kind: 'condition', id: null, group: DEFAULT_GROUP }) },
    { key: 'group', icon: <IconFolderOpen />, label: t('policy.group.new'), testId: 'rules-new-group', onClick: (e) => naming.show(null, e) },
    { key: 'test', icon: <IconPlay />, label: t('policy.test'), testId: 'rules-test', onClick: () => choose({ kind: 'test' }) },
    { key: 'direct', icon: <IconZap />, label: t('policy.direct'), testId: 'rules-direct', hover: <LiveExitPopover query={{ direct: true }} />, onClick: () => choose({ kind: 'direct' }) },
    ...io.actions,
  ]);

  const itemOf = (g: RuleGroup, kind: SetKind) => (s: PolicySet): AreaItem => ({
    key: `${g.id}|${s.id}`, label: s.name, testId: `set-item-${s.id}`, active: at?.kind === kind && at.group === g.id && at.id === s.id,
    parent: g.id === DEFAULT_GROUP ? undefined : g.name,
    lead: kind === 'policy'
      ? <span className="pset-icon policy" title={t('policy.kindPolicy')}><IconPolicySet size={14} /></span>
      : <span className="pset-icon condition" title={t('policy.kindCondition')}><IconConditionSet size={14} /></span>,
    tags: (
      <>
        {g.direct === s.id && <Badge variant="blue">{t('policy.group.primary')}</Badge>}
        {s.issue && (
          <span className="pset-icon unusable" title={`${t('policy.unusable.badge')} · ${issueText(t, s.issue, scoped(cfg!, g.id))}`} data-testid="set-unusable"><IconCircleAlert size={14} /></span>
        )}
      </>
    ),
    meta: (
      <span className="pset-dirmeta">
        <RefsBadge refs={s.refs} set />
        <span className="pset-rulecount" title={t('policy.rules')}><IconList size={11} />{s.rules.length}</span>
      </span>
    ),
    onClick: () => choose({ kind, id: s.id, group: g.id }),
  });

  const groupActions = (g: RuleGroup): (RowAction | false)[] => [
    cfg?.direct_group !== g.id && { key: 'group-direct', icon: IconZap, label: t('policy.group.useDirect'), onClick: () => useForDirect(g) },
    { key: 'group-condition', icon: IconConditionSet, label: t('policy.newCondition'), onClick: () => choose({ kind: 'condition', id: null, group: g.id }) },
    { key: 'group-test', icon: IconPlay, label: t('policy.test'), onClick: () => choose({ kind: 'test', group: g.id }) },
    g.id !== DEFAULT_GROUP && { key: 'group-rename', icon: IconPencil, label: t('policy.rename'), onClick: (el: HTMLElement) => { const r = el.getBoundingClientRect(); naming.show(g, { x: r.left, y: r.top }); } },
    g.id !== DEFAULT_GROUP && { key: 'group-delete', icon: IconTrash, label: t('app.delete'), danger: true, onClick: () => remove(g) },
  ];
  const groupOf = (g: RuleGroup): AreaGroup => ({
    key: g.id, label: g.name, items: [...g.policies.map(itemOf(g, 'policy')), ...g.conditions.map(itemOf(g, 'condition'))],
    marks: (
      <>
        <RefsBadge refs={g.refs} />
        {g.unusable && <span title={t(g.keep_running ? 'policy.unusable.kept' : 'policy.unusable.group')} data-testid="group-unusable"><Badge variant="red">{t('policy.unusable.badge')}</Badge></span>}
      </>
    ),
    tools: (
      <>
        <IconButton icon={IconPlus} iconSize={14} label={t('policy.newPolicy')} data-testid="group-new-policy" onClick={() => choose({ kind: 'policy', id: null, group: g.id })} />
        <RowActions menuOnly actions={groupActions(g)} />
      </>
    ),
  });

  return (
    <div className="hy-page rules-page" data-testid="rules-page">
      <AreaList count={cfg && groups.reduce((n, g) => n + g.policies.length + g.conditions.length, 0)} groups={groups.map(groupOf)} />
      {cfg?.migrated_notice && <TopBanner onClose={dismiss} testId="policy-notice">{t('policy.migratedNotice')}</TopBanner>}
      {pick.kind === 'test' ? <TestPane key={pick.group ?? ''} cfg={cfg} group={pick.group} />
        : !cfg ? null
        : !at ? <DirectPane key={turn} cfg={cfg} onDone={() => open(pick)} />
        : !gone && <SetPane key={turn} kind={at.kind} group={at.group} editing={set} cfg={scoped(cfg, at.group)} view={view}
            onDone={(to, on) => (to ? open({ kind: at.kind, id: to, group: at.group }, on) : open({ kind: 'test' }))} />}
      <GroupModal {...naming.modalProps} editing={naming.data ?? null} taken={groups.map((g) => g.name)} />
      {io.modal}
    </div>
  );
}
