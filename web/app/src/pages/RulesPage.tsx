import { lazy, Suspense, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useLocation, useNavigate } from 'react-router-dom';
import { Badge, Card, IconFilter, IconPlus, IconSearch, IconZap, Table, useModalState, type Column } from '@hy2scale/ui';
import { LiveExitPopover } from '@/components/LiveExitPopover';
import { dismissPolicyNotice, getPolicy, type ConditionSet, type PolicySet } from '@/api/policy';
import SetModal from '@/components/policy/SetModal';
import DirectModal from '@/components/policy/DirectModal';
import TestModal from '@/components/policy/TestModal';
import { refsText } from '@/components/policy/RefsLine';
import { useRulesImportExport } from '@/components/policy/RulesImportExport';
import TopBanner from '@/components/TopBanner';
import { AreaList, type AreaItem } from '@/shell/area';
import { ObjectView, useShownObject } from '@/shell/ObjectView';
import { useViewSwitch } from '@/shell/useViewSwitch';
import { usePageActions } from '@/store/barActions';
import { useLeave } from '@/store/unsaved';
import { usePageView } from '@/store/pageView';
import type { SetKind } from '@/components/policy/shared';

const RulesGraph = lazy(() => import('@/components/policy/graph/RulesGraph'));

/**
 * Rules: one list of policy sets (where connections go, or whether they
 * may) and condition sets (reusable true / false), plus the direct entry.
 */
export default function RulesPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { data: cfg } = useQuery({ queryKey: ['policy'], queryFn: getPolicy });
  const edit = useModalState<{ kind: SetKind; set: PolicySet | ConditionSet | null }>();
  const direct = useModalState();
  const test = useModalState();
  const [view, setView] = usePageView('rules');
  const io = useRulesImportExport(cfg);
  const shown = useShownObject<string>();
  const viewSwitch = useViewSwitch('rules');
  const leave = useLeave();
  // leaving the page returns it to the list: entering always shows the list
  useEffect(() => () => setView('list'), []); // eslint-disable-line react-hooks/exhaustive-deps
  // Other pages may open a policy set (state: { openSet: id }); taken once.
  const location = useLocation();
  const navigate = useNavigate();
  const openSet = (location.state as { openSet?: string } | null)?.openSet;
  useEffect(() => {
    if (!openSet || !cfg) return;
    const set = cfg.policies.find((s) => s.id === openSet);
    if (set) {
      setView('list');
      shown.set(set.id);
    }
    navigate(location.pathname, { replace: true, state: null });
  }, [openSet, cfg]); // eslint-disable-line react-hooks/exhaustive-deps

  type Row = { kind: SetKind; set: PolicySet | ConditionSet };
  const rows: Row[] = [
    ...(cfg?.policies || []).map((set) => ({ kind: 'policy' as const, set })),
    ...(cfg?.conditions || []).map((set) => ({ kind: 'condition' as const, set })),
  ];

  const cols: Column<Row>[] = [
    {
      key: 'name', title: t('policy.name'), sortValue: (r) => r.set.name,
      render: (r) => (
        <span className="pset-name">
          <strong>{r.set.name}</strong>
          {cfg?.direct === r.set.id && <Badge variant="blue">{t('policy.directEntryBadge')}</Badge>}
        </span>
      ),
    },
    {
      key: 'kind', title: t('policy.setKind'), sortValue: (r) => r.kind,
      render: (r) => <Badge variant={r.kind === 'policy' ? 'green' : 'muted'}>{t(r.kind === 'policy' ? 'policy.kindPolicy' : 'policy.kindCondition')}</Badge>,
    },
    { key: 'rules', title: t('policy.rules'), sortValue: (r) => r.set.rules.length, render: (r) => r.set.rules.length },
    { key: 'refs', title: t('policy.usedBy'), render: (r) => <span className="muted">{refsText(r.set.refs, t)}</span> },
  ];
  const dismiss = async () => {
    await dismissPolicyNotice().catch(() => {});
    qc.invalidateQueries({ queryKey: ['policy'] });
  };

  usePageActions('rules', [
    { key: 'policy', icon: <IconPlus />, label: t('policy.newPolicy'), testId: 'rules-new-policy', onClick: (e) => edit.show({ kind: 'policy', set: null }, e) },
    { key: 'condition', icon: <IconFilter />, label: t('policy.newCondition'), testId: 'rules-new-condition', onClick: (e) => edit.show({ kind: 'condition', set: null }, e) },
    { key: 'direct', icon: <IconZap />, label: t('policy.direct'), testId: 'rules-direct', hover: <LiveExitPopover query={{ direct: true }} />, onClick: (e) => direct.show(undefined, e) },
    { key: 'test', icon: <IconSearch />, label: t('policy.test'), testId: 'rules-test', onClick: (e) => test.show(undefined, e) },
    ...io.actions,
    { ...viewSwitch, onClick: async (e) => { if (await leave()) viewSwitch.onClick?.(e); } },
  ]);

  const modals = (
    <>
      <SetModal {...edit.modalProps} kind={edit.data?.kind ?? 'policy'} editing={edit.data?.set ?? null} cfg={cfg} />
      <DirectModal {...direct.modalProps} cfg={cfg} />
      <TestModal {...test.modalProps} cfg={cfg} />
      {io.modal}
    </>
  );

  if (view === 'topo') {
    return (
      <div className="hy-topo-full">
        <Suspense fallback={null}>
          <RulesGraph cfg={cfg} onDirect={(e) => direct.show(undefined, e)} />
        </Suspense>
        {modals}
      </div>
    );
  }

  const row = rows.find((r) => r.set.id === shown.shown);
  const itemOf = (r: Row): AreaItem => ({
    key: r.set.id, label: r.set.name, active: r === row, meta: r.set.rules.length, testId: `set-item-${r.set.id}`,
    onClick: () => shown.show(r.set.id),
  });
  return (
    <div className="hy-page rules-page" data-testid="rules-page">
      <AreaList count={rows.length} groups={[
        { key: 'all', items: [{ key: 'all', label: t('app.all'), active: !row, testId: 'item-all', onClick: () => shown.show(null) }] },
        { key: 'policies', label: t('policy.kindPolicy'), items: rows.filter((r) => r.kind === 'policy').map(itemOf) },
        { key: 'conditions', label: t('policy.kindCondition'), items: rows.filter((r) => r.kind === 'condition').map(itemOf) },
      ]} />
      {cfg?.migrated_notice && <TopBanner onClose={dismiss} testId="policy-notice">{t('policy.migratedNotice')}</TopBanner>}
      {row ? (
        <ObjectView key={`${row.set.id}:${shown.turn}`}>
          <SetModal open onClose={() => shown.set(row.set.id)} kind={row.kind} editing={row.set} cfg={cfg} />
        </ObjectView>
      ) : (
        <Card fill={1} noPadding>
          <Table id="policy.sets" columns={cols} data={rows} rowKey={(r) => r.set.id}
            emptyText={t('policy.noSets')}
            onRowClick={(r, _i, o) => edit.show({ kind: r.kind, set: r.set }, o)} />
        </Card>
      )}
      {modals}
    </div>
  );
}
