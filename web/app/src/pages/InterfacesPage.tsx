import { useState, useCallback, type ReactNode, type MouseEvent } from 'react';
import { useNavSelect } from '@/hooks/useNavSelect';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import clsx from 'clsx';
import {
  Card, Button, Badge, Tooltip, TreeTable, TreeCell, IconEye, IconEyeOff, IconGlobe, IconPencil, IconPlus, IconPower, IconRefreshCw, IconRotateCw,
  IconShare2, IconTrash, IconZap, ActionButtons, actionsColumn, useToast, useConfirm, useSelection,
  type RowAction, type TreeNode, type TreeColumn, type TreeRowMeta,
} from '@hy2scale/ui';
import { ipSortKey } from '@/utils/ipaddr';
import * as api from '@/api';
import type { IfaceEntry, IfaceFamily, IfaceFamilyKey, IfaceAddr, Egress } from '@/api/types';
import { fmtDuration } from '@/hooks/useFormat';
import { isLinkLocal6 } from '@/utils/ipaddr';
import InterfaceModal, { childToBody } from '@/components/InterfaceModal';
import InterfaceDeleteModal from '@/components/InterfaceDeleteModal';
import InterfaceDetailModal from '@/components/InterfaceDetailModal';
import InterfaceParentModal from '@/components/InterfaceParentModal';
import IfaceTypeBadge, { isHiddenIface } from '@/components/IfaceTypeBadge';
import InterfacesTopoView from '@/components/InterfacesTopoView';
import { usePageView, useIfaceOpts } from '@/store/pageView';
import { useNodeStore } from '@/store/node';
import { usePageActions } from '@/store/barActions';
import { useViewSwitch } from '@/shell/useViewSwitch';
import { AreaList, Dot, type AreaItem } from '@/shell/area';
import SelectionBar, { pickRow } from '@/shell/SelectionBar';
import { BulkButtons } from '@/components/SelectionActions';
import { PublicIP } from '@/components/CountryFlag';

type Row = { type: 'iface'; iface: IfaceEntry };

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
  const [view] = usePageView('interfaces');
  const viewSwitch = useViewSwitch('interfaces');
  const hostName = useNodeStore((s) => s.node?.name);

  const { data, isError, error } = useQuery({
    queryKey: ['ifaces'],
    queryFn: api.listInterfaces,
    refetchInterval: 2000,
  });
  const all = data?.interfaces || [];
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

  const srcLabel = (s: string) => t(`iface.src.${s}`, { defaultValue: s });
  const reasonText = (r: string) => t(`iface.reason.${r}`, { defaultValue: r });
  const addrTip = (a: IfaceAddr) => {
    const parts = [a.prefix, srcLabel(a.source)];
    if (a.expires > 0) {
      const left = Math.max(0, Math.round(a.expires - Date.now() / 1000));
      parts.push(t('iface.leaseLeft', { d: fmtDuration(left) || '0s' }));
    }
    return parts.join(' · ');
  };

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

  // ---- cells ----
  const addrLine = (x: IfaceEntry, fam: IfaceFamilyKey) => {
    const f = x[fam];
    const addrs = orderedAddrs(f, fam);
    const badge = egressBadge(x, fam);
    let main: ReactNode = null;
    if (!f || f.mode === 'off' || addrs.length === 0) {
      if (f && f.mode !== 'off' && f.state === 'acquiring') main = <span className="iface-pending">{t('iface.acquiring')}</span>;
      else if (f && f.mode !== 'off' && f.state === 'failed') main = <span className="iface-bad" title={f.error || undefined}>{t('iface.failed')}</span>;
      // Nothing for this family: no line, unless it is the egress.
      else if (!badge) return null;
    } else {
      main = (
        <>
          <Tooltip content={<div className="iface-tip-row">{addrTip(addrs[0])}</div>}>
            <span data-testid={`addr-${fam}`}>{addrs[0].prefix}</span>
          </Tooltip>
          {addrs.length > 1 && (
            <Tooltip content={<div>{addrs.map((a) => <div key={a.prefix} className="iface-tip-row">{addrTip(a)}</div>)}</div>}>
              <Badge variant="muted">+{addrs.length - 1}</Badge>
            </Tooltip>
          )}
        </>
      );
    }
    return (
      <div className="iface-line" data-fam={fam} key={fam}>
        <span className="iface-line-main">{main}{badge}</span>
      </div>
    );
  };
  const addrCell = (x: IfaceEntry) => {
    const lines = FAMS.map((f) => addrLine(x, f)).filter(Boolean);
    return (
      <div className="iface-lines">
        {lines.length ? lines : <div className="iface-line"><span className="iface-muted">—</span></div>}
      </div>
    );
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

  const pubLine = (x: IfaceEntry, fam: IfaceFamilyKey) => {
    const p = x.public?.[fam];
    let c: ReactNode;
    if (!p) return null;
    if (!p.ok) c = <span className="iface-bad" title={p.error || undefined} data-testid={`pub-${fam}-bad`}>{t('iface.unavailable')}</span>;
    else c = (
      <>
        <PublicIP className="iface-pub-ip" testId={`pub-${fam}`} ip={p.ip}
          title={p.checked ? t('iface.checkedAt', { time: new Date(p.checked * 1000).toLocaleString() }) : undefined} />
        {p.direct && <span className="iface-tag faint" data-testid="tag-direct">{t('iface.direct')}</span>}
      </>
    );
    return <div className="iface-line" data-fam={fam} key={fam}>{c}</div>;
  };

  const pubCell = (x: IfaceEntry) => {
    const detectable = !!(x.public?.ipv4 || x.public?.ipv6);
    const busy = refreshing.has(x.name);
    return (
      <div
        className={clsx('iface-lines', detectable && 'iface-pub', busy && 'busy')}
        role={detectable ? 'button' : undefined}
        title={detectable ? t('iface.refreshPublic') : undefined}
        data-testid="pub-cell"
        onClick={detectable ? (e) => { e.stopPropagation(); if (!busy) refreshPublic(x.name); } : undefined}
      >
        {detectable
          ? FAMS.map((f) => pubLine(x, f))
          : <div className="iface-line"><span className="iface-muted">—</span></div>}
      </div>
    );
  };

  const openEdit = (x: IfaceEntry, e?: MouseEvent) => {
    if (e) setClickPos(anchorOf(e));
    setModal({ parent: list.find((p) => p.name === x.parent) || null, editing: x });
  };

  const nameCell = (r: Row, meta: TreeRowMeta) => {
    const x = r.iface;
    const child = x.kind === 'child';
    return (
      <TreeCell meta={meta}>
        <span className="iface-name-wrap">
          {child
            ? <button type="button" className="iface-name iface-name-link" data-testid="child-edit"
                onClick={(e) => openEdit(x, e)}>{x.name}</button>
            : <span className="iface-name">{x.name}</span>}
          <IfaceTypeBadge iface={x} />
          {x.role && <span className="iface-tag" data-testid="tag-role">{t(`iface.role.${x.role}`)}</span>}
          {punchIface === x.name && <span className="iface-tag punch" data-testid="tag-punch">{t('iface.punchTag')}</span>}
          {peerEgress.has(x.name) && <span className="iface-tag" data-testid="tag-peer-egress">{t('iface.peerEgressTag')}</span>}
          {child && <span className="iface-tag" data-testid="tag-mode">{t(x.mode === 'system' ? 'iface.modeSystem' : 'iface.modeBuiltin')}</span>}
          {child && x.vlan?.enabled && <span className="iface-tag" data-testid="tag-vlan">{t('iface.vlanTag', { id: x.vlan.id })}</span>}
          {child && x.enabled === false && <span className="iface-tag off">{t('iface.disabledTag')}</span>}
          {!x.up && x.enabled !== false && <span className="iface-tag off">{t('iface.down')}</span>}
          {x.wireless && <span className="iface-tag faint">{t('iface.wireless')}</span>}
        </span>
      </TreeCell>
    );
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

  // ---- tree ----
  const buildNodes = (): TreeNode<Row>[] => {
    const children = list.filter((x) => x.kind === 'child');
    const others = list.filter((x) => x.kind !== 'child');
    const tops = [...others];
    const loopback = (x: IfaceEntry) => x.name === 'lo' || !!x.ipv4?.addrs?.some((a) => a.prefix.startsWith('127.'));
    // NICs, then other links (addressed first), container networks last.
    const rank = (x: IfaceEntry) => (x.kind === 'physical' ? 0 : x.container ? 4 : loopback(x) ? 3 : hasAddr(x) ? 1 : 2);
    tops.sort((a, b) => rank(a) - rank(b) || byName(a, b));
    const known = new Set(others.map((x) => x.name));

    const node = (x: IfaceEntry): TreeNode<Row> => {
      const kids = children.filter((c) => c.parent === x.name).sort(byName);
      return {
        key: x.name,
        data: { type: 'iface', iface: x },
        expanded: true,
        className: clsx('iface-row', x.kind === 'child' && 'sub-row', x.enabled === false && 'disabled-row'),
        children: x.kind !== 'child' && kids.length ? kids.map(node) : undefined,
      };
    };
    const out = tops.map(node);
    // A child whose parent NIC is gone still gets its own row.
    for (const c of children.filter((c) => !known.has(c.parent)).sort(byName)) out.push(node(c));
    return out;
  };

  const columns: TreeColumn<Row>[] = [
    { key: 'name', title: t('iface.name'), className: 'col-name', render: nameCell,
      sortValue: (r) => (r.type === 'iface' ? r.iface.name : null) },
    {
      key: 'addr', title: t('iface.address'), className: 'col-iface-addr',
      render: (r) => r.type === 'iface'
        ? addrCell(r.iface)
        : null,
      sortValue: (r) => (r.type === 'iface' ? ipSortKey(orderedAddrs(r.iface.ipv4, 'ipv4')[0]?.prefix || orderedAddrs(r.iface.ipv6, 'ipv6')[0]?.prefix) : null),
    },
    { key: 'pub', title: t('iface.publicIp'), className: 'col-iface-pub', render: (r) => (r.type === 'iface' ? pubCell(r.iface) : null),
      sortValue: (r) => (r.type === 'iface' ? ipSortKey(r.iface.public?.ipv4?.ip || r.iface.public?.ipv6?.ip) : null) },
    actionsColumn<Row>((r) => ifaceActions(r.iface)),
  ];

  const cap = data?.capability;
  const capReason = cap && !cap.children ? (cap.reason ? t(`iface.cap.${cap.reason}`, { defaultValue: cap.reason }) : t('iface.cap.unavailable')) : '';
  const parents = list.filter((x) => x.kind === 'physical' && x.can_have_children).sort(byName);
  const detailIface = detail ? list.find((x) => x.name === detail) || null : null;
  const selParent = selectedItems.length === 1 && selectedItems[0].kind === 'physical' && selectedItems[0].can_have_children && !capReason
    ? selectedItems[0] : null;
  const detectable = (x: IfaceEntry) => !!(x.public?.ipv4 || x.public?.ipv6);
  const refreshOne = (x: IfaceEntry) => { if (!refreshing.has(x.name)) refreshPublic(x.name); };
  const leased = (x: IfaceEntry) => x.kind === 'child' && x.enabled !== false && x.ipv4?.mode === 'dhcp';

  /** What can be done to one interface: at the end of its row, and in the bar over the topology. */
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

  // Of the selected interfaces, in the content bar: what they have in
  // common. Over the topology, which has no rows, one selected interface
  // has its own actions there.
  const selActions = () => {
    if (view === 'topo' && selectedItems.length === 1) return <ActionButtons actions={ifaceActions(selectedItems[0])} />;
    const children = selectedItems.every((x) => x.kind === 'child');
    const pub = selectedItems.filter(detectable);
    const dhcp = selectedItems.filter(leased);
    const extra = <>
      {children && dhcp.length > 0 && <Button size="sm" icon={<IconRotateCw size={14} />} onClick={() => dhcp.forEach(renew)} data-testid="bulk-renew">{t('iface.renew')}</Button>}
      {pub.length > 0 && <Button size="sm" icon={<IconRefreshCw size={14} />} onClick={() => pub.forEach(refreshOne)} data-testid="bulk-refresh-public">{t('iface.refreshPublic')}</Button>}
    </>;
    if (!children) return extra;
    return (
      <BulkButtons selected={selectedItems} isEnabled={(x) => x.enabled !== false} onToggle={(on) => setEnabled(selectedItems, on)}
        onDelete={(el) => { const r = el.getBoundingClientRect(); setClickPos({ x: r.left + r.width / 2, y: r.top + r.height / 2 }); setDeleting(selectedItems); }}>
        {extra}
      </BulkButtons>
    );
  };

  const onRowClick = (node: TreeNode<Row>, _meta: unknown, origin: { x: number; y: number }) => {
    setDetailFrom(origin);
    setDetail(node.data.iface.name);
  };

  const nodes = buildNodes();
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
    // the topology has it in its style menu
    view !== 'topo' && hiddenCount > 0 && {
      key: 'hidden', icon: showHidden ? <IconEye /> : <IconEyeOff />, label: t('iface.showHidden'), active: showHidden, testId: 'show-hidden',
      onClick: () => setShowHidden(!showHidden),
    },
    viewSwitch,
  ]);
  // The directory: the interfaces, sub-interfaces under their parent.
  const items: AreaItem[] = nodes.flatMap((n) => [n, ...(n.children || []).map((c) => ({ ...c, sub: true }))]).map((n) => {
    const x = n.data.iface;
    return {
      key: n.key, label: x.name, depth: 'sub' in n ? 1 : 0, muted: x.enabled === false,
      lead: <Dot tone={x.enabled === false ? 'gray' : x.up ? 'green' : 'red'} />,
      active: selection.count === 1 && selection.selected.has(n.key),
      onClick: () => pickRow(selection, n.key),
      onOpen: (el) => { const r = el.getBoundingClientRect(); setDetailFrom({ x: r.left + r.width / 2, y: r.top + r.height / 2 }); setDetail(x.name); },
    };
  });
  const directory = <AreaList count={list.length} groups={[{ key: 'ifaces', items }]} />;
  const emptyText = <span>{isError ? `${t('iface.loadFailed')}: ${String((error as any)?.message || error)}` : data ? t('iface.empty') : t('app.loading')}</span>;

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

  if (view === 'topo') {
    return (
      <div className="hy-topo-full">
        {directory}
        <InterfacesTopoView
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
        />
        {modals}
      </div>
    );
  }

  return (
    <div className="hy-page">
      {directory}
      {actionBar}
      <Card noPadding>
        <TreeTable
          id="interfaces"
          columns={columns}
          nodes={nodes}
          paginate={false}
          selection={selection}
          isSelectable={(node) => node.data.type === 'iface'}
          onRowClick={onRowClick}
          emptyText={emptyText}
        />
      </Card>
      {modals}
    </div>
  );
}
