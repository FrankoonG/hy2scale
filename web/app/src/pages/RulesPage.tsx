import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useLocation, useNavigate } from 'react-router-dom';
import { IconConditionSet, IconList, IconPlay, IconPlus, IconPolicySet, IconZap } from '@hy2scale/ui';
import { dismissPolicyNotice, getPolicy, type PolicySet } from '@/api/policy';
import { LiveExitPopover } from '@/components/LiveExitPopover';
import TopBanner from '@/components/TopBanner';
import DirectPane from '@/components/policy/DirectPane';
import { RefsBadge } from '@/components/policy/RefsLine';
import { useRulesImportExport } from '@/components/policy/RulesImportExport';
import SetPane, { type SetTab } from '@/components/policy/SetPane';
import TestPane from '@/components/policy/TestPane';
import type { SetKind } from '@/components/policy/shared';
import { AreaList, type AreaItem } from '@/shell/area';
import { usePageActions } from '@/store/barActions';
import { useLeave } from '@/store/unsaved';

/** What the content shows: the dry run, the direct entry, or a set (no id: a new one). */
type Pick = { kind: 'test' | 'direct' } | { kind: SetKind; id: string | null };

/**
 * Rules: the directory lists the policy sets (where connections go, or
 * whether they may) and the condition sets (reusable true / false); the
 * page edits the one picked.
 */
export default function RulesPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { data: cfg } = useQuery({ queryKey: ['policy'], queryFn: getPolicy });
  const io = useRulesImportExport(cfg);
  const leave = useLeave();
  // `turn` changes with every opening: an editor starts from what the node has
  const [{ pick, turn, tab }, setState] = useState<{ pick: Pick; turn: number; tab?: SetTab }>({ pick: { kind: 'test' }, turn: 0 });
  const open = (next: Pick, tab?: SetTab) => setState((s) => ({ pick: next, turn: s.turn + 1, tab }));
  const choose = async (next: Pick) => {
    if (JSON.stringify(next) !== JSON.stringify(pick) && await leave()) open(next);
  };

  const id = 'id' in pick ? pick.id : null;
  const listOf = (kind: SetKind) => (kind === 'policy' ? cfg?.policies : cfg?.conditions) || [];
  const set = 'id' in pick && id ? listOf(pick.kind).find((s) => s.id === id) ?? null : null;
  const gone = !!id && !!cfg && !set;
  useEffect(() => { if (gone) open({ kind: 'test' }); }, [gone]);

  // Other pages and the search may open a set (state: { openSet: id }); taken once.
  const location = useLocation();
  const navigate = useNavigate();
  const openSet = (location.state as { openSet?: string } | null)?.openSet;
  useEffect(() => {
    if (!openSet || !cfg) return;
    const kind = (['policy', 'condition'] as const).find((k) => listOf(k).some((s) => s.id === openSet));
    if (kind) open({ kind, id: openSet });
    navigate(location.pathname, { replace: true, state: null });
  }, [openSet, cfg]); // eslint-disable-line react-hooks/exhaustive-deps

  const dismiss = async () => {
    await dismissPolicyNotice().catch(() => {});
    qc.invalidateQueries({ queryKey: ['policy'] });
  };

  usePageActions('rules', [
    { key: 'policy', icon: <IconPlus />, label: t('policy.newPolicy'), testId: 'rules-new-policy', onClick: () => choose({ kind: 'policy', id: null }) },
    { key: 'condition', icon: <IconConditionSet />, label: t('policy.newCondition'), testId: 'rules-new-condition', onClick: () => choose({ kind: 'condition', id: null }) },
    { key: 'test', icon: <IconPlay />, label: t('policy.test'), testId: 'rules-test', onClick: () => choose({ kind: 'test' }) },
    { key: 'direct', icon: <IconZap />, label: t('policy.direct'), testId: 'rules-direct', hover: <LiveExitPopover query={{ direct: true }} />, onClick: () => choose({ kind: 'direct' }) },
    ...io.actions,
  ]);

  const itemOf = (kind: SetKind) => (s: PolicySet): AreaItem => ({
    key: s.id, label: s.name, testId: `set-item-${s.id}`, active: pick.kind === kind && id === s.id,
    lead: kind === 'policy'
      ? <span className="pset-icon policy" title={t('policy.kindPolicy')}><IconPolicySet size={14} /></span>
      : <span className="pset-icon condition" title={t('policy.kindCondition')}><IconConditionSet size={14} /></span>,
    meta: (
      <span className="pset-dirmeta">
        <RefsBadge refs={s.refs} />
        <span className="pset-rulecount" title={t('policy.rules')}><IconList size={11} />{s.rules.length}</span>
      </span>
    ),
    onClick: () => choose({ kind, id: s.id }),
  });

  return (
    <div className="hy-page rules-page" data-testid="rules-page">
      <AreaList count={cfg && cfg.policies.length + cfg.conditions.length} empty={cfg && t('policy.noSets')}
        groups={[{ key: 'sets', items: [...listOf('policy').map(itemOf('policy')), ...listOf('condition').map(itemOf('condition'))] }]} />
      {cfg?.migrated_notice && <TopBanner onClose={dismiss} testId="policy-notice">{t('policy.migratedNotice')}</TopBanner>}
      {pick.kind === 'test' ? <TestPane cfg={cfg} />
        : !cfg ? null
        : pick.kind === 'direct' ? <DirectPane key={turn} cfg={cfg} onDone={() => open(pick)} />
        : !gone && <SetPane key={turn} kind={pick.kind} editing={set} cfg={cfg} startTab={tab} onDone={(to, at) => (to ? open({ kind: pick.kind as SetKind, id: to }, at) : open({ kind: 'test' }))} />}
      {io.modal}
    </div>
  );
}
