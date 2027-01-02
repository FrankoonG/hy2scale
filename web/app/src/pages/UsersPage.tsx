import { useCallback, useMemo, useState } from 'react';
import { useNavSelect } from '@/hooks/useNavSelect';
import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Card, Badge, IconPlus, IconLogOut, IconPencil, IconPower, IconShare2, IconTrash, IconUndo, Table, Tooltip, IconCircleAlert,
  actionsColumn, useToast, useSelection, useModalState, type Column,
} from '@hy2scale/ui';
import type { UserConfig, Session, PasswordConflicts } from '@/api';
import * as api from '@/api';
import { GiB } from '@/hooks/useFormat';
import { useUserActions, isLeaving } from '@/hooks/useUserActions';
import { ListScope } from '@/hooks/useDeselectOnBlankClick';
import { isPast } from '@/utils/date';
import { ExitViaCell, exitViaSortValue } from '@/components/ExitViaCell';
import { LiveExitPopover } from '@/components/LiveExitPopover';
import UserModal from '@/components/UserModal';
import UserInfoModal, { type UserInfoTab } from '@/components/UserInfoModal';
import ShareUserModal from '@/components/ShareUserModal';
import { useImportExport } from '@/components/ImportExport';
import { AreaList } from '@/shell/area';
import { exitFacet, useFacets } from '@/shell/facets';
import { useAskedOpen } from '@/hooks/useNavSelect';
import { usePageFilter } from '@/store/searchScope';
import { BarButton } from '@/shell/BarButton';
import SelectionBar from '@/shell/SelectionBar';
import { usePageActions } from '@/store/barActions';
import { usePageView } from '@/store/pageView';
import ViewPane from '@/shell/ViewPane';
import UsageMeter from '@/components/UsageMeter';
import { BulkButtons, pickSelected } from '@/components/SelectionActions';
import { boldMarkup } from '@/utils/richText';
import { userKind, rowGroups } from '@/components/users/userKind';
import { useRuleGroups } from '@/components/policy/groups';

const gb = (digits: number) => (b: number) => (b / GiB).toFixed(digits) + ' GB';
const noSessions: Session[] = [];

export default function UsersPage() {
  const { t } = useTranslation();
  const ie = useImportExport('users');
  const toast = useToast();
  const queryClient = useQueryClient();

  const edit = useModalState<string | null>();      // user id; null = new user
  // row click: details; username click: proxies (share links)
  const info = useModalState<{ user: UserConfig; tab: UserInfoTab }>();
  const share = useModalState<string>();             // user id

  const { data: users = [] } = useQuery({ queryKey: ['users'], queryFn: api.getUsers, refetchInterval: 5000 });
  const { data: conflicts = {} } = useQuery<PasswordConflicts>({ queryKey: ['userConflicts'], queryFn: api.getUserConflicts, refetchInterval: 5000 });
  const { data: sessions = [] } = useQuery({ queryKey: ['sessions'], queryFn: api.getSessions, refetchInterval: 3000 });

  const sessionsByUser = useMemo(() => {
    const m = new Map<string, Session[]>();
    for (const s of sessions) {
      const list = m.get(s.username);
      if (list) list.push(s); else m.set(s.username, [s]);
    }
    return m;
  }, [sessions]);
  // The dialog follows the live user row (traffic etc. keep polling); the
  // snapshot taken on open covers the close animation after a delete.
  const infoUser = (info.data && users.find((u) => u.id === info.data!.user.id)) || info.data?.user || null;

  const handleKick = useCallback(async (s: Session) => {
    try {
      await api.kickSession(s.key);
      toast.success(t('devices.kicked'));
      queryClient.invalidateQueries({ queryKey: ['sessions'] });
    } catch (e: any) { toast.error(String(e.message || e)); }
  }, [queryClient, toast, t]);

  // a policy-kind user's exit: the rule groups its rows enter here
  const ruleGroups = useRuleGroups();
  const groupsOfUser = (u: UserConfig) => {
    const seen = new Map<string, string>();
    for (const r of rowGroups(u, ruleGroups)) if (r.policy && !seen.has(r.policy)) seen.set(r.policy, r.name);
    return Array.from(seen, ([id, name]) => ({ id, name }));
  };
  const navigate = useNavigate();

  // ---- what is listed: the words of the search and the directory's filters ----
  const [q, setQ] = useState('');
  usePageFilter(q, setQ);
  const words = q.trim().toLowerCase();
  const found = words ? users.filter((u) => [u.username, u.exit_via, ...(u.exit_paths || []), ...groupsOfUser(u).map((p) => p.name)]
    .some((x) => x?.toLowerCase().includes(words))) : users;
  const online = (u: UserConfig) => (sessionsByUser.get(u.username)?.length ?? 0) > 0;
  const exitsOf = (u: UserConfig) => {
    const kind = userKind(u);
    if (kind === 'access') return [{ key: 'access', label: t('users.nodeAccess') }];
    if (kind === 'policy') return groupsOfUser(u).map((p) => ({ key: `set:${p.id}`, label: p.name }));
    const to = exitViaSortValue(u.exit_via, u.exit_paths);
    return [to ? { key: `to:${to}`, label: to } : { key: 'direct', label: t('audit.exitKind.direct') }];
  };
  const { shown, groups } = useFacets(found, [
    { key: 'status', label: t('users.status'), options: [
      { key: 'enabled', label: t('users.enabled'), test: (u) => u.enabled },
      { key: 'disabled', label: t('users.disabled'), test: (u) => !u.enabled },
      { key: 'online', label: t('users.online'), test: online },
      { key: 'over', label: t('users.overLimit'), test: (u) => u.traffic_limit > 0 && u.traffic_used >= u.traffic_limit },
      { key: 'expired', label: t('users.expired'), test: (u) => isPast(u.expiry_date) },
    ] },
    exitFacet(t('users.exitKind'), found, exitsOf),
    { key: 'type', label: t('app.type'), options: [
      { key: 'shared', label: t('users.shared'), test: (u) => !!u.shared },
      { key: 'sub', label: t('users.subscriptionTab'), test: (u) => !!u.sub?.token },
    ] },
  ]);

  const { view } = usePageView('users');
  const selection = useSelection(shown.map((u) => u.id));
  useNavSelect(useMemo(() => shown.map((u) => u.id), [shown]), selection);
  const selected = pickSelected(shown, selection.selected, (u) => u.id);
  const actions = useUserActions();
  const leaving = isLeaving(selected);


  const userColumns: Column<UserConfig>[] = [
    {
      key: 'username', title: t('users.username'), width: '120px',
      sortValue: (u) => u.username,
      render: (u) => (
        <span className="name-with-mark">
          {conflicts[u.username] && (
            <Tooltip content={
              <div className="cell-small">
                <div className="tip-title">{t('users.conflictWarning')}</div>
                {Object.entries(conflicts[u.username]).map(([proxy, others]) => (
                  <div key={proxy}>{proxy}: {others.join(', ')}</div>
                ))}
              </div>
            }>
              <IconCircleAlert size={14} className="alert-mark" />
            </Tooltip>
          )}
          <a className="peer-link peer-name-cell" onClick={(e) => { e.stopPropagation(); info.show({ user: u, tab: 'proxies' }, e); }}>{u.username}</a>
          {u.shared && (
            <Tooltip content={<div className="cell-small">{u.shared.members.map((m) => <div key={m.node_id || m.name}>{m.name}</div>)}</div>}>
              <span data-testid="user-shared-tag"><Badge variant="blue">{t('users.sharedTag', { count: u.shared.members.length })}</Badge></span>
            </Tooltip>
          )}
          {u.sub?.token && <span data-testid="user-sub-badge"><Badge variant="green">{t('users.subscriptionTab')}</Badge></span>}
        </span>
      ),
    },
    {
      key: 'exit', title: t('users.exitKind'), className: 'cell-wide',
      sortValue: (u) => {
        const kind = userKind(u);
        if (kind === 'access') return t('users.nodeAccess');
        if (kind === 'policy') return groupsOfUser(u).map((p) => p.name).join(', ') || null;
        return exitViaSortValue(u.exit_via, u.exit_paths);
      },
      render: (u) => {
        const kind = userKind(u);
        if (kind === 'access') return <span className="cell-small" data-testid="user-exit-access">{t('users.nodeAccess')}</span>;
        if (kind === 'policy') {
          const ps = groupsOfUser(u);
          if (!ps.length) return <span className="text-muted cell-small">{t('users.rowDisabled')}</span>;
          // a group's name opens it on the Rules page
          return (
            <span className="cell-small user-exit-policy" data-testid="user-exit-policy">
              {ps.map((p, i) => (
                <span key={p.id}>
                  {i > 0 && ', '}
                  <Tooltip content={<LiveExitPopover query={{ user: u.id, set: p.id }} />}>
                    <a className="user-exit-set" data-set={p.id}
                      onClick={(e) => { e.stopPropagation(); navigate('/rules', { state: { openGroup: p.id } }); }}>{p.name}</a>
                  </Tooltip>
                </span>
              ))}
            </span>
          );
        }
        return (
          <div className="cell-exit">
            <ExitViaCell exitVia={u.exit_via} exitPaths={u.exit_paths} exitMode={u.exit_mode} live={{ user: u.id }} />
          </div>
        );
      },
    },
    {
      key: 'devices', title: t('users.devices'), width: '80px', className: 'col-right',
      sortValue: (u) => sessionsByUser.get(u.username)?.length ?? 0,
      render: (u) => {
        const list = sessionsByUser.get(u.username);
        // with a limit: the devices it counts (with the other holders' of a
        // shared user) out of the limit
        const limited = (u.max_devices ?? 0) > 0;
        if (!limited && (!list || list.length === 0)) return <span className="text-muted">—</span>;
        const used = limited ? u.devices_used ?? 0 : list!.length;
        const badge = (
          <span data-testid="user-devices">
            <Badge variant={limited && used >= u.max_devices! ? 'orange' : 'green'}>
              {limited ? `${used}/${u.max_devices}` : used}
            </Badge>
          </span>
        );
        if (!list || list.length === 0) return badge;
        return (
          <Tooltip content={
            <div className="cell-small">
              {list.map((s) => <div key={s.key}>{s.protocol} <span className="mono">{s.remote_ip}</span></div>)}
            </div>
          }>
            {badge}
          </Tooltip>
        );
      },
    },
    {
      key: 'traffic', title: t('users.traffic'), width: '130px', className: 'col-right cell-wide',
      sortValue: (u) => u.traffic_used,
      render: (u) => <UsageMeter used={u.traffic_used} limit={u.traffic_limit} format={gb(2)} formatLimit={gb(1)} />,
    },
    {
      key: 'expiry', title: t('users.expiry'), width: '90px', className: 'col-right',
      sortValue: (u) => {
        if (!u.expiry_date) return null;
        const ts = Date.parse(u.expiry_date);
        return Number.isNaN(ts) ? null : ts;
      },
      render: (u) => <span className={`cell-small${isPast(u.expiry_date) ? ' text-bad' : ''}`}>{u.expiry_date || '—'}</span>,
    },
    actionsColumn<UserConfig>((u) => [
      { key: 'edit', icon: IconPencil, label: t('app.edit'), onClick: (el) => edit.show(u.id, el) },
      { key: 'share', icon: IconShare2, label: t('users.share'), onClick: (el) => share.show(u.id, el) },
      { key: 'toggle', icon: IconPower, label: t(u.enabled ? 'app.bulkDisable' : 'app.bulkEnable'), onClick: () => actions.toggle([u], !u.enabled) },
      { key: 'reset', icon: IconUndo, label: t('users.bulkResetTraffic'), onClick: () => actions.reset([u]) },
      u.shared
        ? { key: 'delete', icon: IconLogOut, label: t('users.leave'), danger: true, onClick: () => actions.remove([u]) }
        : { key: 'delete', icon: IconTrash, label: t('app.delete'), danger: true, onClick: () => actions.remove([u]) },
      u.shared && { key: 'delete-everywhere', icon: IconTrash, label: t('users.deleteEverywhere'), danger: true, onClick: () => actions.deleteEverywhere(u) },
    ]),
  ];

  usePageActions('users', [
    { key: 'add', icon: <IconPlus />, label: t('users.addUser'), testId: 'user-add', onClick: (e) => edit.show(null, e) },
    ...ie.actions,
  ]);
  // the search opens a user's details
  useAskedOpen((id) => { const u = users.find((x) => x.id === id); if (u) info.show({ user: u, tab: 'details' }); return !!u; });
  const dialogs = (
    <>
      <UserModal
        {...edit.modalProps}
        editing={edit.data ? users.find((u) => u.id === edit.data) || null : null}
      />
      {ie.modal}
      <ShareUserModal
        {...share.modalProps}
        user={share.data ? users.find((u) => u.id === share.data) || null : null}
      />
    </>
  );

  return (
    <div className="hy-page">
      <AreaList count={shown.length} groups={groups} />
      <SelectionBar count={selection.count} onClear={selection.clear}>
        <BulkButtons selected={selected} isEnabled={(u) => u.enabled}
          onToggle={(enabled) => actions.toggle(selected, enabled)} onDelete={() => actions.remove(selected)}
          deleteLabel={leaving ? t('users.leave') : undefined} deleteIcon={leaving ? IconLogOut : undefined}>
          <BarButton icon={IconUndo} label={t('users.bulkResetTraffic')} onClick={() => actions.reset(selected)} testId="bulk-reset" />
        </BulkButtons>
      </SelectionBar>
      <ViewPane view={view} selected={selection.selected}><Card fill={1} noPadding>
        <ListScope selection={selection}>
          <Table
            id="users"
            view={view === 'cards' ? 'cards' : 'table'}
            columns={userColumns}
            data={shown}
            rowKey={(u) => u.id}
            rowClassName={(u) => !u.enabled ? 'disabled-row' : undefined}
            emptyText={boldMarkup(t('users.noUsers'))}
            selection={selection}
            onRowClick={(u, _i, origin) => info.show({ user: u, tab: 'details' }, origin)}
          />
        </ListScope>
      </Card></ViewPane>

      {dialogs}

      <UserInfoModal
        {...info.modalProps}
        user={infoUser}
        tab={info.data?.tab ?? 'details'}
        sessions={(infoUser && sessionsByUser.get(infoUser.username)) || noSessions}
        conflicts={infoUser ? conflicts[infoUser.username] : undefined}
        onKick={handleKick}
        onEdit={(u, from) => { info.close(); edit.show(u.id, from); }}
        onShare={(u, from) => share.show(u.id, from)}
      />
    </div>
  );
}
