import { useState, useCallback, type MouseEvent, type ReactNode } from 'react';
import { useNavSelect } from '@/hooks/useNavSelect';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import clsx from 'clsx';
import {
  Badge, Card, IconEye, IconEyeOff, IconGlobe, IconPencil, IconPlus, IconPower, IconRefreshCw, IconRotateCw,
  IconShare2, IconTrash, IconZap, Table, Tooltip, actionsColumn, useToast, useConfirm, useSelection, type Column, type RowAction,
} from '@hy2scale/ui';
import * as api from '@/api';
import type { IfaceEntry, IfaceFamily, IfaceFamilyKey, IfaceAddr, Egress } from '@/api/types';
import { ipSortKey, isLinkLocal6 } from '@/utils/ipaddr';
import InterfaceModal, { childToBody } from '@/components/InterfaceModal';
import InterfaceDeleteModal from '@/components/InterfaceDeleteModal';
import InterfaceDetailModal from '@/components/InterfaceDetailModal';
import InterfaceParentModal from '@/components/InterfaceParentModal';
import IfaceTypeBadge, { isHiddenIface } from '@/components/IfaceTypeBadge';
import InterfacesTopoView from '@/components/InterfacesTopoView';
import { useIfaceOpts } from '@/store/ifaceOpts';
import { useNodeStore } from '@/store/node';
import { usePageActions } from '@/store/barActions';
import { usePageView } from '@/store/pageView';
import ViewPane from '@/shell/ViewPane';
import { ListScope } from '@/hooks/useDeselectOnBlankClick';
import { PublicIP } from '@/components/CountryFlag';
import { AreaList, Dot, type AreaItem } from '@/shell/area';
import { BarActions, BarButton } from '@/shell/BarButton';
import SelectionBar from '@/shell/SelectionBar';
import { BulkButtons } from '@/components/SelectionActions';

const FAMS: IfaceFamilyKey[] = ['ipv4', 'ipv6'];
const FAM_LABEL: Record<IfaceFamilyKey, string> = { ipv4: 'IPv4', ipv6: 'IPv6' };
const FAM_SHORT: Record<IfaceFamilyKey, string> = { ipv4: 'v4', ipv6: 'v6' };

// Primary first as the backend sends it; for IPv6 a link-local entry is
// never shown as the primary when a routable one exists.
function orderedAddrs(f: IfaceFamily | undefined, fam: IfaceFamilyKey): IfaceAddr[] {
  const a = f?.addrs || [];
  if (fam === 'ipv6' && a.length > 1 && isLinkLocal6(a[0].prefix)) {
    const i = a.findIndex((x) => !isLinkLocal6(x.prefix));
    if (i > 0) return [a[i], ...a.filter((_, j) => j !== i)];
  }
  return a;
}

const hasAddr = (x: IfaceEntry) => (x.ipv4?.addrs?.length || 0) + (x.ipv6?.addrs?.length || 0) > 0;
const byName = (a: IfaceEntry, b: IfaceEntry) => a.name.localeCompare(b.name, undefined, { numeric: true });

export default function InterfacesPage() {
  const { t } = useTranslation();
  const toast = useToast();
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const hostName = useNodeStore((s) => s.node?.name);

  const { data, isError, error } = useQuery({
    queryKey: ['ifaces'],
    queryFn: api.listInterfaces,
    refetchInterval: 2000,
  });
  const all = data?.interfaces || [];
  const { view } = usePageView('interfaces');
  const showHidden = useIfaceOpts((s) => s.showHidden);
  const setShowHidden = useIfaceOpts((s) => s.setShowHidden);
  const hiddenCount = all.filter(isHiddenIface).length;
  // Visible set: NICs and sub-interfaces; the rest only on request.
  const list = showHidden ? all : all.filter((x) => !isHiddenIface(x));
  const egress: Egress = data?.egress || { ipv4: '', ipv6: '' };
  // the punch interface is shown only while this node accepts punches
  const punchIface = data?.punch_enabled ? (data.punch || '').split('/')[0] : null;

  const [detail, setDetail] = useState<string | null>(null);
  const [detailFrom, setDetailFrom] = useState<{ x: number; y: number } | undefined>();
  const [picking, setPicking] = useState(false);
  const [refreshing, setRefreshing] = useState<Set<string>>(new Set());
  const [egressBusy, setEgressBusy] = useState(false);
  const [clickPos, setClickPos] = useState<{ x: number; y: number } | undefined>();
  const [modal, setModal] = useState<{ parent: IfaceEntry | null; editing: IfaceEntry | null } | null>(null);
  const [deleting, setDeleting] = useState<IfaceEntry[]>([]);
  const selection = useSelection(list.map((x) => x.name));
  useNavSelect(list.map((x) => x.name), selection);

  const invalidate = useCallback(() => {
    queryClient.invalidateQueries({ queryKey: ['ifaces'] });
    queryClient.invalidateQueries({ queryKey: ['interfaces'] });
  }, [queryClient]);

  const anchorOf = (e: MouseEvent) => {
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
  };

  const reasonText = (r: string) => t(`iface.reason.${r}`, { defaultValue: r });

  // ---- egress ----
  const putEgress = async (next: Egress) => {
    setEgressBusy(true);
    try {
      await api.setEgress(next);
      invalidate();
    } catch (e: any) {
      toast.error(String(e.message || e));
    } finally {
      setEgressBusy(false);
    }
  };
  const switchEgress = (fam: IfaceFamilyKey, name: string) => putEgress({ ...egress, [fam]: name });
  // interfaces other nodes may choose as their exit interface
  const peerEgress = new Set(data?.peer_egress || []);
  const putPeerEgress = async (name: string, enabled: boolean) => {
    setEgressBusy(true);
    try {
      await api.setPeerEgress(name, enabled);
      invalidate();
    } catch (e: any) {
      toast.error(String(e.message || e));
    } finally {
      setEgressBusy(false);
    }
  };
  const putPunch = async (name: string) => {
    setEgressBusy(true);
    try {
      await api.setPunchInterface(name);
      invalidate();
    } catch (e: any) {
      toast.error(String(e.message || e));
    } finally {
      setEgressBusy(false);
    }
  };
  const canPunch = (x: IfaceEntry) => x.up && !!(x.ipv4?.addrs?.length || x.ipv6?.addrs?.length);
  const clearEgress = async (fam: IfaceFamilyKey) => {
    const ok = await confirm({
      title: t('iface.clearEgressTitle', { fam: FAM_LABEL[fam] }),
      message: t('iface.clearEgressMsg', { fam: FAM_LABEL[fam] }),
      danger: true,
      confirmText: t('app.confirm'),
      cancelText: t('app.cancel'),
    });
    if (ok) putEgress({ ...egress, [fam]: '' });
  };

  // Why a selected egress is unhealthy ('' = healthy).
  const egressWarning = (x: IfaceEntry, fam: IfaceFamilyKey): string => {
    const f = x[fam];
    if (!f || f.mode === 'off') return reasonText('family_off');
    if (!x.up) return reasonText('down');
    if (!f.addrs?.length) return reasonText('no_address');
    const u = x.egress_usable?.[fam];
    if (u && !u.ok) return reasonText(u.reason);
    const p = x.public?.[fam];
    if (p && p.ok === false) return p.error ? `${t('iface.publicFailed')}: ${p.error}` : t('iface.publicFailed');
    return '';
  };

  const egressBadge = (x: IfaceEntry, fam: IfaceFamilyKey) => {
    if (!data || egress[fam] !== x.name) return null;
    const warn = egressWarning(x, fam);
    return (
      <span
        className={clsx('hy-badge iface-egress', warn && 'warn')}
        title={warn || t('iface.egressOn', { fam: FAM_LABEL[fam] })}
        data-testid={`egress-${fam}`}
        data-state={warn ? 'warn' : 'on'}
      >{FAM_SHORT[fam]}</span>
    );
  };

  // Set / clear this interface as a family's egress (single selection).
  const canEgress = (x: IfaceEntry, fam: IfaceFamilyKey) => {
    const u = x.egress_usable?.[fam];
    return !!u && (u.ok || u.reason === 'no_address');
  };

  const refreshPublic = async (name: string) => {
    setRefreshing((s) => new Set(s).add(name));
    try {
      await api.refreshPublicIP(name);
      invalidate();
    } catch (e: any) {
      toast.error(String(e.message || e));
    } finally {
      setRefreshing((s) => { const n = new Set(s); n.delete(name); return n; });
    }
  };

  const openEdit = (x: IfaceEntry, e?: MouseEvent) => {
    if (e) setClickPos(anchorOf(e));
    setModal({ parent: list.find((p) => p.name === x.parent) || null, editing: x });
  };

  // ---- actions ----
  const renew = async (x: IfaceEntry) => {
    try {
      await api.renewIface(x.name);
      toast.success(t('iface.renewSent', { name: x.name }));
      invalidate();
    } catch (e: any) { toast.error(String(e.message || e)); }
  };
  const setEnabled = async (xs: IfaceEntry[], enabled: boolean) => {
    try {
      for (const x of xs) {
        if ((x.enabled !== false) === enabled) continue;
        const body = childToBody(x);
        body.enabled = enabled;
        await api.updateChildIface(x.name, body);
      }
    } catch (e: any) { toast.error(String(e.message || e)); }
    invalidate();
  };
  const toggleEnabled = (x: IfaceEntry) => setEnabled([x], x.enabled === false);
  const selectedItems = list.filter((x) => selection.selected.has(x.name));

  // ---- order ----
  const children = list.filter((x) => x.kind === 'child').sort(byName);
  const others = list.filter((x) => x.kind !== 'child');
  const loopback = (x: IfaceEntry) => x.name === 'lo' || !!x.ipv4?.addrs?.some((a) => a.prefix.startsWith('127.'));
  // NICs, then other links (addressed first), container networks last.
  const rank = (x: IfaceEntry) => (x.kind === 'physical' ? 0 : x.container ? 4 : loopback(x) ? 3 : hasAddr(x) ? 1 : 2);
  const tops = [...others].sort((a, b) => rank(a) - rank(b) || byName(a, b));
  const known = new Set(others.map((x) => x.name));
  const withKids = (xs: IfaceEntry[]) => xs.flatMap((x) => [{ x, depth: 0 }, ...children.filter((c) => c.parent === x.name).map((c) => ({ x: c, depth: 1 }))]);

  const cap = data?.capability;
  const capReason = cap && !cap.children ? (cap.reason ? t(`iface.cap.${cap.reason}`, { defaultValue: cap.reason }) : t('iface.cap.unavailable')) : '';
  const parents = list.filter((x) => x.kind === 'physical' && x.can_have_children).sort(byName);
  const detailIface = detail ? list.find((x) => x.name === detail) || null : null;
  const selParent = selectedItems.length === 1 && selectedItems[0].kind === 'physical' && selectedItems[0].can_have_children && !capReason
    ? selectedItems[0] : null;
  const detectable = (x: IfaceEntry) => !!(x.public?.ipv4 || x.public?.ipv6);
  const refreshOne = (x: IfaceEntry) => { if (!refreshing.has(x.name)) refreshPublic(x.name); };
  const leased = (x: IfaceEntry) => x.kind === 'child' && x.enabled !== false && x.ipv4?.mode === 'dhcp';

  /** What can be done to one interface: in its menu in the directory, and in the bar while it is selected. */
  function ifaceActions(x: IfaceEntry): (RowAction | false)[] {
    const child = x.kind === 'child';
    const from = (el: HTMLElement) => { const r = el.getBoundingClientRect(); setClickPos({ x: r.left + r.width / 2, y: r.top + r.height / 2 }); };
    return [
      child && { key: 'edit', icon: IconPencil, label: t('app.edit'), onClick: (el) => { from(el); openEdit(x); } },
      child && { key: 'toggle', icon: IconPower, label: t(x.enabled === false ? 'app.bulkEnable' : 'app.bulkDisable'), onClick: () => toggleEnabled(x) },
      x.kind === 'physical' && x.can_have_children && !capReason && {
        key: 'add', icon: IconPlus, label: t('iface.addChild'), onClick: (el) => { from(el); setModal({ parent: x, editing: null }); },
      },
      leased(x) && { key: 'renew', icon: IconRotateCw, label: t('iface.renew'), onClick: () => renew(x) },
      detectable(x) && { key: 'refresh', icon: IconRefreshCw, label: t('iface.refreshPublic'), onClick: () => refreshOne(x) },
      ...FAMS.map((fam): RowAction | false => (
        egress[fam] === x.name
          ? { key: `egress-${fam}`, testId: `egress-clear-${fam}`, icon: IconGlobe, menu: true, disabled: egressBusy,
            label: t('iface.clearEgressTitle', { fam: FAM_LABEL[fam] }), onClick: () => clearEgress(fam) }
          : canEgress(x, fam) && { key: `egress-${fam}`, testId: `egress-set-${fam}`, icon: IconGlobe, menu: true, disabled: egressBusy,
            label: t('iface.egressSet', { fam: FAM_LABEL[fam] }), onClick: () => switchEgress(fam, x.name) }
      )),
      punchIface !== null && (punchIface === x.name
        ? { key: 'punch', testId: 'punch-clear', icon: IconZap, menu: true, disabled: egressBusy, label: t('iface.punchClear'), onClick: () => putPunch('') }
        : canPunch(x) && { key: 'punch', testId: 'punch-set', icon: IconZap, menu: true, disabled: egressBusy, label: t('iface.punchSet'), onClick: () => putPunch(x.name) }),
      x.name !== 'lo' && (peerEgress.has(x.name)
        ? { key: 'offer', testId: 'peer-egress-off', icon: IconShare2, menu: true, disabled: egressBusy, label: t('iface.peerEgressOff'), onClick: () => putPeerEgress(x.name, false) }
        : { key: 'offer', testId: 'peer-egress-on', icon: IconShare2, menu: true, disabled: egressBusy, label: t('iface.peerEgressOn'), onClick: () => putPeerEgress(x.name, true) }),
      child && { key: 'delete', icon: IconTrash, label: t('app.delete'), danger: true, onClick: (el) => { from(el); setDeleting([x]); } },
    ];
  }

  // In the content bar: one selected interface's own actions; of several,
  // what they have in common.
  const selActions = () => {
    if (selectedItems.length === 1) return <BarActions actions={ifaceActions(selectedItems[0])} />;
    const own = selectedItems.every((x) => x.kind === 'child');
    const pub = selectedItems.filter(detectable);
    const dhcp = selectedItems.filter(leased);
    const extra = <>
      {own && dhcp.length > 0 && <BarButton icon={IconRotateCw} label={t('iface.renew')} onClick={() => dhcp.forEach(renew)} testId="bulk-renew" />}
      {pub.length > 0 && <BarButton icon={IconRefreshCw} label={t('iface.refreshPublic')} onClick={() => pub.forEach(refreshOne)} testId="bulk-refresh-public" />}
    </>;
    if (!own) return extra;
    return (
      <BulkButtons selected={selectedItems} isEnabled={(x) => x.enabled !== false} onToggle={(on) => setEnabled(selectedItems, on)}
        onDelete={(el) => { const r = el.getBoundingClientRect(); setClickPos({ x: r.left + r.width / 2, y: r.top + r.height / 2 }); setDeleting(selectedItems); }}>
        {extra}
      </BulkButtons>
    );
  };

  const otherNames = (exclude: string) => list
    .filter((x) => x.name !== exclude && !x.container)
    .sort(byName)
    .map((x) => x.name);

  // Actions of the selected interfaces, in the content bar.
  const actionBar = <SelectionBar count={selection.count} onClear={selection.clear}>{selActions()}</SelectionBar>;
  usePageActions('interfaces', [
    {
      key: 'add', icon: <IconPlus />, label: t('iface.addChild'), testId: 'add-child', hover: capReason || undefined,
      disabled: !!capReason || parents.length === 0,
      onClick: (e) => {
        setClickPos(anchorOf(e));
        // One selected NIC that takes children: skip the picker.
        if (selParent) setModal({ parent: selParent, editing: null });
        else setPicking(true);
      },
    },
    // the canvas has it in its style menu
    view === 'list' && hiddenCount > 0 && {
      key: 'hidden', icon: showHidden ? <IconEye /> : <IconEyeOff />, label: t('iface.showHidden'), active: showHidden, testId: 'show-hidden',
      onClick: () => setShowHidden(!showHidden),
    },
  ]);
  /** What is wrong with it, else its address. */
  const subLine = (x: IfaceEntry) => {
    if (x.enabled === false) return t('iface.disabledTag');
    if (!x.up) return <span className="bad">{t('iface.down')}</span>;
    const addrs = FAMS.flatMap((fam) => (x[fam]?.mode === 'off' ? [] : orderedAddrs(x[fam], fam))).map((a) => a.prefix);
    if (addrs.length) return <span title={addrs.join('\n')} data-testid="addr">{addrs[0]}</span>;
    const f = FAMS.map((fam) => x[fam]).find((v) => v && v.mode !== 'off' && (v.state === 'acquiring' || v.state === 'failed'));
    if (f?.state === 'failed') return <span className="bad" title={f.error || undefined}>{t('iface.failed')}</span>;
    return f ? t('iface.acquiring') : '—';
  };
  // The directory: the interfaces, sub-interfaces under their parent.
  const item = ({ x, depth }: { x: IfaceEntry; depth: number }): AreaItem => ({
    key: x.name, label: x.name, depth, muted: x.enabled === false,
    lead: <Dot tone={x.enabled === false ? 'gray' : x.up ? 'green' : 'red'} />,
    tags: <IfaceTypeBadge iface={x} />,
    // which families leave by it
    meta: FAMS.some((fam) => egress[fam] === x.name) ? <>{FAMS.map((fam) => egressBadge(x, fam))}</> : undefined,
    sub: subLine(x), subMeta: x.role ? t(`iface.role.${x.role}`) : undefined, actions: ifaceActions(x),
    active: selection.count === 1 && selection.selected.has(x.name),
    onClick: () => selection.selectKeys([x.name]),
    onOpen: (el) => { const r = el.getBoundingClientRect(); setDetailFrom({ x: r.left + r.width / 2, y: r.top + r.height / 2 }); setDetail(x.name); },
  });
  const main = (x: IfaceEntry) => !isHiddenIface(x);
  // a sub-interface whose NIC is gone still has its place
  const mainRows = [...withKids(tops.filter(main)), ...children.filter((c) => !known.has(c.parent)).map((x) => ({ x, depth: 0 }))];
  const otherRows = withKids(tops.filter((x) => !main(x)));
  const directory = (
    <AreaList count={list.length} selection={selection} groups={[
      { key: 'ifaces', items: mainRows.map(item) },
      { key: 'others', label: t('iface.others'), items: otherRows.map(item) },
    ]} />
  );
  const emptyText = <span>{isError ? `${t('iface.loadFailed')}: ${String((error as any)?.message || error)}` : data ? t('iface.empty') : t('app.loading')}</span>;

  // ---- the list ----
  const addrLine = (x: IfaceEntry, fam: IfaceFamilyKey) => {
    const f = x[fam];
    const addrs = f && f.mode !== 'off' ? orderedAddrs(f, fam) : [];
    const badge = egressBadge(x, fam);
    let main: ReactNode = null;
    if (addrs.length) {
      main = (
        <>
          <span data-testid={`addr-${fam}`}>{addrs[0].prefix}</span>
          {addrs.length > 1 && (
            <Tooltip content={<div className="cell-lines">{addrs.map((a) => <span key={a.prefix}>{a.prefix}</span>)}</div>}><Badge variant="muted">+{addrs.length - 1}</Badge></Tooltip>
          )}
        </>
      );
    } else if (f && f.mode !== 'off' && f.state === 'acquiring') main = <span className="iface-pending">{t('iface.acquiring')}</span>;
    else if (f && f.mode !== 'off' && f.state === 'failed') main = <span className="iface-bad" title={f.error || undefined}>{t('iface.failed')}</span>;
    return main || badge ? <span className="iface-line" key={fam} data-fam={fam}>{main}{badge}</span> : null;
  };
  const pubLine = (x: IfaceEntry, fam: IfaceFamilyKey) => {
    const p = x.public?.[fam];
    if (!p) return null;
    return (
      <span className="iface-line" key={fam} data-fam={fam}>
        {p.ok ? <PublicIP ip={p.ip} testId={`pub-${fam}`} /> : <span className="iface-bad" title={p.error || undefined}>{t('iface.unavailable')}</span>}
      </span>
    );
  };
  const lines = (xs: ReactNode[]) => {
    const some = xs.filter(Boolean);
    return some.length ? <div className="cell-lines">{some}</div> : <span className="text-muted">—</span>;
  };
  type Row = { x: IfaceEntry; depth: number };
  const columns: Column<Row>[] = [
    {
      key: 'name', title: t('iface.name'), className: 'col-name', hideable: false, sortValue: ({ x }) => x.name,
      render: ({ x }) => (
        <span className="name-with-mark">
          <Dot tone={x.enabled === false ? 'gray' : x.up ? 'green' : 'red'} />
          <span className="peer-name-cell">{x.name}</span>
          <IfaceTypeBadge iface={x} />
          {x.role && <span className="iface-tag">{t(`iface.role.${x.role}`)}</span>}
          {punchIface === x.name && <span className="iface-tag punch" data-testid="tag-punch">{t('iface.punchTag')}</span>}
          {peerEgress.has(x.name) && <span className="iface-tag" data-testid="tag-peer-egress">{t('iface.peerEgressTag')}</span>}
          {x.kind === 'child' && x.vlan?.enabled && <span className="iface-tag" data-testid="tag-vlan">{t('iface.vlanTag', { id: x.vlan.id })}</span>}
          {x.enabled === false ? <span className="iface-tag off">{t('iface.disabledTag')}</span> : !x.up && <span className="iface-tag off">{t('iface.down')}</span>}
        </span>
      ),
    },
    {
      key: 'addr', title: t('iface.address'), sortValue: ({ x }) => ipSortKey(orderedAddrs(x.ipv4, 'ipv4')[0]?.prefix || orderedAddrs(x.ipv6, 'ipv6')[0]?.prefix),
      render: ({ x }) => lines(FAMS.map((fam) => addrLine(x, fam))),
    },
    {
      key: 'pub', title: t('iface.publicIp'), sortValue: ({ x }) => ipSortKey(x.public?.ipv4?.ip || x.public?.ipv6?.ip),
      render: ({ x }) => lines(FAMS.map((fam) => pubLine(x, fam))),
    },
    actionsColumn<Row>(({ x }) => ifaceActions(x)),
  ];

  const modals = (
    <>
      <InterfaceParentModal
        open={picking}
        onClose={() => setPicking(false)}
        candidates={parents}
        animateFrom={clickPos}
        onNext={(parent) => { setPicking(false); setModal({ parent, editing: null }); }}
      />

      <InterfaceDetailModal
        open={!!detailIface}
        onClose={() => setDetail(null)}
        iface={detailIface}
        parent={detailIface?.kind === 'child' ? list.find((p) => p.name === detailIface.parent) : undefined}
        animateFrom={detailFrom}
        onEdit={() => { const x = detailIface!; setDetail(null); openEdit(x); }}
        onToggle={() => toggleEnabled(detailIface!)}
        onRenew={() => renew(detailIface!)}
        onDelete={() => { const x = detailIface!; setDetail(null); setDeleting([x]); }}
        onAddChild={detailIface?.kind === 'physical' && detailIface.can_have_children
          ? () => { const x = detailIface!; setDetail(null); setModal({ parent: x, editing: null }); }
          : undefined}
        addChildDisabledReason={capReason}
      />

      <InterfaceModal
        open={!!modal}
        onClose={() => setModal(null)}
        parent={modal?.parent ?? null}
        editing={modal?.editing ?? null}
        parentName={modal?.editing?.parent ?? modal?.parent?.name ?? ''}
        parents={parents}
        existingNames={list.map((x) => x.name)}
        animateFrom={clickPos}
      />

      <InterfaceDeleteModal
        open={deleting.length > 0}
        onClose={() => setDeleting([])}
        targets={deleting}
        candidates={deleting.length ? otherNames(deleting[0].name) : []}
        animateFrom={clickPos}
        onDeleted={selection.clear}
      />
    </>
  );

  return (
    <div className={view === 'canvas' ? 'hy-topo-full' : 'hy-page'}>
      {directory}
      <ViewPane view={view} selected={selection.selected}>{view === 'list' ? (
        <Card fill={1} noPadding>
          {actionBar}
          <ListScope selection={selection}>
            <Table id="interfaces.list" columns={columns} data={[...mainRows, ...otherRows]} rowKey={(r) => r.x.name} depth={(r) => r.depth}
              paginate={false} selection={selection} emptyText={emptyText} rowClassName={({ x }) => (x.enabled === false ? 'disabled-row' : undefined)}
              onRowClick={({ x }, _i, origin) => { setDetailFrom(origin); setDetail(x.name); }} />
          </ListScope>
        </Card>
      ) : <InterfacesTopoView
        list={list}
        egress={egress}
        punchIface={punchIface}
        peerEgress={peerEgress}
        loaded={!!data || isError}
        emptyText={emptyText}
        selection={selection}
        actions={actionBar}
        hostName={hostName}
        egressWarning={egressWarning}
        onOpenDetail={(name, anchor) => { setDetailFrom(anchor); setDetail(name); }}
        showHidden={showHidden}
        onShowHidden={setShowHidden}
        hiddenCount={hiddenCount}
      />}</ViewPane>
      {modals}
    </div>
  );
}
