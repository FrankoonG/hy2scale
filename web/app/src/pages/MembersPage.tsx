import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useLocation } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Card, Badge, Button, IconCrown, IconEyeOff, IconLink, IconLogOut, IconPlus, IconShield, IconShieldCheck, IconTrash, IconUserPlus, Table,
  Toggle, actionsColumn, useConfirm, useModalState, useSelection, useToast, type Column,
} from '@hy2scale/ui';
import {
  getMeshNetworks, setMeshEnabled, leaveMeshNetwork, setMeshMemberRole, removeMeshMember, forgetMeshMember, transferMeshNetwork,
  getMeshAdmissions, resolveMeshAdmission, type MeshMember, type MeshNetwork,
} from '@/api/mesh';
import ResponsiveActions from '@/components/ResponsiveActions';
import { AreaList, Dot } from '@/shell/area';
import { ContentActions } from '@/shell/ContentActions';
import { pickRow } from '@/shell/SelectionBar';
import { usePageActions } from '@/store/barActions';
import { ListScope } from '@/hooks/useDeselectOnBlankClick';
import { pickSelected } from '@/components/SelectionActions';
import MeshAddModal from '@/components/mesh/MeshAddModal';
import MeshInviteModal from '@/components/mesh/MeshInviteModal';
import { boldMarkup } from '@/utils/richText';

const roleVariant = (r?: string) => (r === 'creator' ? 'blue' : r === 'admin' ? 'green' : 'muted') as 'blue' | 'green' | 'muted';
const can = (n: MeshNetwork, right: string) => (n.my_rights || []).includes(right);
/** Creators remove admins and members; admins remove members. */
const canRemove = (n: MeshNetwork, m: MeshMember) => can(n, 'remove') && m.device !== n.device && m.role !== 'creator'
  && (n.role === 'creator' || m.role === 'member' || !m.role);
const label = (m: MeshMember) => m.name || m.device.slice(0, 12);

/** Joins waiting for approval: both sides see the same six digits. */
function Admissions({ net }: { net: MeshNetwork }) {
  const { t } = useTranslation();
  const toast = useToast();
  const queryClient = useQueryClient();
  const { data = [] } = useQuery({
    queryKey: ['mesh-admissions', net.id], queryFn: () => getMeshAdmissions(net.id).catch(() => []),
    refetchInterval: 5000, enabled: net.enabled,
  });
  if (data.length === 0) return null;
  const admitter = can(net, 'invite');
  const decide = (id: string, approve: boolean) => resolveMeshAdmission(net.id, id, approve)
    .catch((e: any) => toast.error(String(e.message || e)))
    .finally(() => queryClient.invalidateQueries({ queryKey: ['mesh-admissions', net.id] }));
  return (
    <div className="mesh-admissions">
      {data.map((p) => (
        <div key={p.id} className="mesh-admission" data-testid={`mesh-admission-${p.id}`}>
          <b>{t(admitter ? 'mesh.pending' : 'mesh.awaiting')}</b>
          <code className="mono">{p.sas.replace(/^(\d{3})(\d{3})$/, '$1 $2')}</code>
          <span className="mono">{p.device.slice(0, 16)}</span>
          {admitter && <>
            <Button size="sm" variant="primary" onClick={() => decide(p.id, true)}>{t('mesh.approve')}</Button>
            <Button size="sm" variant="danger" onClick={() => decide(p.id, false)}>{t('mesh.deny')}</Button>
          </>}
        </div>
      ))}
    </div>
  );
}

/** One network: its state, joins waiting, and its members. `pick`: a member chosen in the directory. */
function NetworkView({ net, pick, onPicked, onInvite }: {
  net: MeshNetwork; pick?: { device: string; turn: number }; onPicked: (device?: string) => void; onInvite: (id: string, e: React.MouseEvent) => void;
}) {
  const { t } = useTranslation();
  const toast = useToast();
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const [busy, setBusy] = useState(false);
  const members = net.members || [];
  const online = members.filter((m) => m.online).length;
  const selection = useSelection(members.map((m) => m.device));
  const selected = pickSelected(members, selection.selected, (m) => m.device);
  const one = selected.length === 1 ? selected[0] : null;
  const removable = selected.filter((m) => canRemove(net, m));
  useEffect(() => { if (pick?.device) pickRow(selection, pick.device); else if (pick) selection.clear(); }, [pick?.turn]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { onPicked(one?.device); }, [one?.device]); // eslint-disable-line react-hooks/exhaustive-deps

  const run = async (op: () => Promise<unknown>) => {
    try { await op(); selection.clear(); queryClient.invalidateQueries({ queryKey: ['mesh'] }); }
    catch (e: any) { toast.error(String(e.message || e)); }
  };
  const remove = async (ms: MeshMember[]) => {
    const names = ms.map(label).join(', ');
    if (!await confirm({ title: t('mesh.remove'), message: t('mesh.removeConfirm', { name: names, net: net.name }), confirmText: t('mesh.remove'), danger: true })) return;
    run(() => Promise.all(ms.map((m) => removeMeshMember(net.id, m.device))));
  };
  const transfer = async (m: MeshMember) => {
    if (!await confirm({ title: t('mesh.transfer'), message: t('mesh.transferConfirm', { name: label(m), net: net.name }), confirmText: t('mesh.transfer'), danger: true })) return;
    run(() => transferMeshNetwork(net.id, m.device));
  };

  const toggle = async (on: boolean) => {
    setBusy(true);
    try { await setMeshEnabled(net.id, on); queryClient.invalidateQueries({ queryKey: ['mesh'] }); }
    catch (e: any) { toast.error(String(e.message || e)); }
    finally { setBusy(false); }
  };
  const leave = async () => {
    if (!await confirm({ title: t('mesh.leave'), message: t('mesh.leaveConfirm', { name: net.name }), confirmText: t('mesh.leave'), danger: true })) return;
    try { await leaveMeshNetwork(net.id); queryClient.invalidateQueries({ queryKey: ['mesh'] }); }
    catch (e: any) { toast.error(String(e.message || e)); }
  };

  if (net.state === 'removed' || net.state === 'left') {
    const drop = async () => {
      if (!await confirm({ title: t('mesh.deleteLocal'), message: t('mesh.deleteLocalConfirm', { name: net.name }), confirmText: t('mesh.deleteLocal'), danger: true })) return;
      run(() => leaveMeshNetwork(net.id));
    };
    const author = net.departure && (members.find((m) => m.device === net.departure!.author)?.name || net.departure.author.slice(0, 12));
    return (
      <Card>
        <ContentActions><Button size="sm" variant="danger" icon={<IconTrash size={14} />} onClick={drop} data-testid={`mesh-delete-${net.id}`}>{t('mesh.deleteLocal')}</Button></ContentActions>
        <Badge variant="warn">{t(`mesh.state.${net.state}`)}</Badge>
        {net.departure && <p>{t(net.state === 'removed' ? 'mesh.removedDetails' : 'mesh.leftDetails', {
          author, time: new Date(net.departure.at).toLocaleString(),
        })}</p>}
      </Card>
    );
  }

  const columns: Column<MeshMember>[] = [
    {
      key: 'name', title: t('mesh.member'), sortValue: (m) => m.name || m.device, render: (m) => (
        <>
          <b>{m.name || t('mesh.unnamed')}</b>
          {m.device === net.device && <> <Badge variant="blue">{t('mesh.self')}</Badge></>}
          <span className="peer-addr-sub mono">{m.device.slice(0, 16)}</span>
        </>
      ),
    },
    { key: 'ipv4', title: 'IPv4', sortValue: (m) => m.ipv4 || null, render: (m) => <span className="mono">{m.ipv4}</span> },
    { key: 'ipv6', title: 'IPv6', sortValue: (m) => m.ipv6 || null, render: (m) => <span className="mono">{m.ipv6}</span> },
    { key: 'role', title: t('mesh.role'), sortValue: (m) => m.role, render: (m) => <Badge variant={roleVariant(m.role)}>{t(`mesh.roles.${m.role}`)}</Badge> },
    {
      key: 'state', title: t('mesh.status'), sortValue: (m) => (m.online ? 1 : 0), render: (m) => (
        m.online
          ? <><Badge variant="green">{t(`mesh.path.${m.path}`)}</Badge>{m.latency_ms != null && <span className="mono"> {m.latency_ms} ms</span>}</>
          : m.no_relay ? <Badge variant="warn">{t('mesh.path.no_relay')}</Badge> : <Badge variant="muted">{t('mesh.path.offline')}</Badge>
      ),
    },
    actionsColumn<MeshMember>((m) => {
      const other = m.device !== net.device;
      const admin = m.role === 'admin';
      return [
        other && can(net, 'role') && m.role !== 'creator' && {
          key: 'role', icon: admin ? IconShield : IconShieldCheck, label: t(admin ? 'mesh.unmakeAdmin' : 'mesh.makeAdmin'),
          onClick: () => run(() => setMeshMemberRole(net.id, m.device, admin ? 'member' : 'admin')),
        },
        canRemove(net, m) && { key: 'remove', icon: IconTrash, label: t('mesh.remove'), danger: true, onClick: () => remove([m]) },
        other && !m.online && { key: 'forget', icon: IconEyeOff, label: t('mesh.forget'), onClick: () => run(() => forgetMeshMember(net.id, m.device)) },
        other && can(net, 'transfer') && m.role !== 'creator' && { key: 'transfer', icon: IconCrown, label: t('mesh.transfer'), menu: true, onClick: () => transfer(m) },
      ];
    }),
  ];

  return (
    <Card noPadding>
      <ContentActions>
        <ResponsiveActions selectedCount={selection.count} onClearSelection={selection.clear} narrowAt={selection.count ? 1100 : 640}>
          {removable.length > 0 && (
            <Button size="sm" variant="danger" icon={<IconTrash size={14} />} data-testid="mesh-member-remove" onClick={() => remove(removable)}>{t('mesh.remove')}</Button>
          )}
          <Toggle size="sm" checked={net.enabled} disabled={busy} onChange={(e) => toggle(e.target.checked)} data-testid={`mesh-enable-${net.id}`} />
          {can(net, 'invite') && <Button size="sm" icon={<IconUserPlus size={14} />} onClick={(e) => onInvite(net.id, e)} data-testid={`mesh-invite-${net.id}`}>{t('mesh.invite')}</Button>}
          <Button size="sm" variant="danger" icon={<IconLogOut size={14} />} disabled={!can(net, 'leave')} title={can(net, 'leave') ? undefined : t('mesh.transferFirst')}
            onClick={leave} data-testid={`mesh-leave-${net.id}`}>{t('mesh.leave')}</Button>
      </ResponsiveActions>
      </ContentActions>
      <div className="mesh-net-meta">
        {net.role && <Badge variant={roleVariant(net.role)}>{t(`mesh.roles.${net.role}`)}</Badge>}
        <span className="mono" title={t('mesh.onlineCount')}>{online}/{members.length}</span>
        <span>{t('mesh.myAddress')}: <span className="mono">{[net.ipv4, net.ipv6].filter(Boolean).join(' · ')}</span></span>
        <span>{t('mesh.ranges')}: <span className="mono">{[net.ipv4_prefix, net.ipv6_prefix].filter(Boolean).join(' · ')}</span></span>
        {net.state && net.state !== 'online' && <Badge variant="warn">{t(`mesh.state.${net.state}`, { defaultValue: t('mesh.state.other') })}</Badge>}
      </div>
      <Admissions net={net} />
      <ListScope selection={selection}>
        <Table id={`mesh-${net.id}`} columns={columns} data={members} rowKey={(m) => m.device} emptyText={t('mesh.noMembers')} selection={selection} />
      </ListScope>
    </Card>
  );
}

export default function MembersPage() {
  const { t } = useTranslation();
  const { data: nets = [] } = useQuery({ queryKey: ['mesh'], queryFn: getMeshNetworks, refetchInterval: 5000 });
  const add = useModalState<'create' | 'join'>();
  const invite = useModalState<string>();

  usePageActions('members', [
    { key: 'new', icon: <IconPlus />, label: t('mesh.new'), testId: 'mesh-new', onClick: (e) => add.show('create', e) },
    { key: 'join', icon: <IconLink />, label: t('mesh.joinTitle'), testId: 'mesh-join', onClick: (e) => add.show('join', e) },
  ]);

  // one network at a time: the one chosen in the directory, else the first
  const [chosen, setChosen] = useState('');
  const net = nets.find((n) => n.id === chosen) || nets[0];
  const [pick, setPick] = useState<{ net: string; device: string; turn: number }>();
  const [member, setMember] = useState<string>();
  // another place may ask for a network or a member (navigation state { net, member })
  const location = useLocation();
  const asked = location.state as { net?: string; member?: string } | null;
  useEffect(() => {
    if (!asked?.net) return;
    setChosen(asked.net);
    setPick((p) => ({ net: asked.net!, device: asked.member ?? '', turn: (p?.turn ?? 0) + 1 }));
  }, [location.key]); // eslint-disable-line react-hooks/exhaustive-deps
  const gone = (n: MeshNetwork) => n.state === 'removed' || n.state === 'left';
  const items = nets.flatMap((n) => [
    {
      key: n.id, label: n.name, muted: !n.enabled || gone(n), active: n === net && !member, testId: `mesh-item-${n.id}`,
      lead: <Dot tone={gone(n) || !n.enabled ? 'gray' : n.state === 'online' ? 'green' : 'orange'} />,
      meta: gone(n) ? undefined : `${(n.members || []).filter((m) => m.online).length}/${(n.members || []).length}`,
      onClick: () => { setChosen(n.id); setMember(undefined); setPick({ net: n.id, device: '', turn: (pick?.turn ?? 0) + 1 }); },
    },
    ...(n === net && !gone(n) ? n.members || [] : []).map((m) => ({
      key: `${n.id}/${m.device}`, label: m.name || m.device.slice(0, 12), parent: n.name, depth: 1, muted: !m.online, active: member === m.device,
      lead: <Dot tone={m.online ? 'green' : 'gray'} />, meta: m.online && m.latency_ms != null ? `${m.latency_ms}ms` : undefined,
      onClick: () => setPick({ net: n.id, device: m.device, turn: (pick?.turn ?? 0) + 1 }),
    })),
  ]);

  return (
    <div className="hy-page">
      <AreaList count={nets.length} groups={[{ key: 'networks', items }]} />
      {net
        ? <NetworkView key={net.id} net={net} pick={pick?.net === net.id ? pick : undefined} onPicked={setMember} onInvite={(id, e) => invite.show(id, e)} />
        : <div className="hy-empty">{boldMarkup(t('mesh.empty'))}</div>}
      <MeshAddModal {...add.modalProps} mode={add.data ?? 'create'} />
      <MeshInviteModal {...invite.modalProps} network={invite.data ?? ''} />
    </div>
  );
}
