import { useState, useCallback, useMemo, useRef, type ReactNode } from 'react';
import { useNavSelect } from '@/hooks/useNavSelect';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  IconExternalLink, IconLink, IconNetwork, IconPencil, IconPlus, IconPower, IconShare2, IconTrash, IconZap,
  Card, Table, actionsColumn, useToast, useConfirm, useSelection, type Column, type RowAction,
} from '@hy2scale/ui';
import type { TopologyNode } from '@/api';
import * as api from '@/api';
import { useNodeStore } from '@/store/node';
import { SELF_KEY, isOwnNode } from '@/utils/nodeKeys';
import { fmtRate } from '@/hooks/useFormat';
import NodeModal from '@/components/NodeModal';
import NodeImportModal from '@/components/NodeImportModal';
import EditSelfModal from '@/components/EditSelfModal';
import RemoteModal from '@/components/RemoteModal';
import NodeDetailModal from '@/components/NodeDetailModal';
import NodeShareModal from '@/components/NodeShare';
import { useImportExport } from '@/components/ImportExport';
import NodesGraphView from '@/components/NodesGraphView';
import { useDeselectOnBlankClick } from '@/hooks/useDeselectOnBlankClick';
import { versionAtLeast } from '@/utils/version';
import { latencyClass } from '@/utils/latency';
import { ipSortKey } from '@/utils/ipaddr';
import { fmtPunchAddr, punchesFor } from '@/utils/punch';
import VersionBadge from '@/components/VersionBadge';
import { PublicIP } from '@/components/CountryFlag';
import { BarActions, BarButton } from '@/shell/BarButton';
import SelectionBar from '@/shell/SelectionBar';
import { BulkButtons } from '@/components/SelectionActions';
import { AreaList, Dot } from '@/shell/area';
import { usePageActions } from '@/store/barActions';
import { usePageView } from '@/store/pageView';
import ViewPane from '@/shell/ViewPane';
import { remoteChains, useRemoteAccess } from '@/utils/remoteAuth';

/** A node of the tree, under the node it is reached through. */
interface Entry { key: string; n: TopologyNode; depth: number }

export default function NodesPage() {
  const { t } = useTranslation();
  const ie = useImportExport('nodes');
  // Hole-punched routes this node works on (state per route address)
  const { data: punchStatus = [] } = useQuery({ queryKey: ['punchStatus'], queryFn: api.getPunchStatus, refetchInterval: 5000 });
  const fmtAddr = (a: string) => fmtPunchAddr(t, a);
  const punchBadge = (name: string) => {
    const sts = punchesFor(punchStatus, name);
    if (!sts.length) return null;
    const best = sts.find((p) => p.state === 'connected') || sts.find((p) => p.state === 'punching') || sts[0];
    const tone = best.state === 'connected' ? 'blue' : best.state === 'failed' ? 'red' : '';
    const tip = sts.map((p) => `${fmtAddr(p.addr)}: ${t(`punch.state.${p.state}`)}${p.reason ? ` (${t(`punch.reason.${p.reason}`, { defaultValue: p.reason })})` : ''}${p.mapping ? ` → ${p.mapping}` : ''}`).join('\n');
    return <span className={`area-mark ${tone}`} title={tip} data-testid="punch-badge" data-state={best.state} data-reason={best.reason || ''}><IconZap size={12} /></span>;
  };
  const toast = useToast();
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const { node, topology, setTopology, syncingNodes, setSyncing, clearSyncing } = useNodeStore();
  // Nodes one click away (relay trust / a remote sign-in in this tab); not
  // from inside another node's UI, which has no further remote hop.
  const remoteMap = useMemo(() => remoteChains(topology), [topology]);
  const unlocked = useRemoteAccess(remoteMap, !(window as any).__PROXY__);

  const [modalOpen, setModalOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [editSelfOpen, setEditSelfOpen] = useState(false);
  const [editingName, setEditingName] = useState<string | null>(null);
  // Add Node opened from the Punch button: the node and its mesh path.
  const [punchFor, setPunchFor] = useState<{ name: string; signal: string } | null>(null);
  const [clickPos, setClickPos] = useState<{ x: number; y: number } | undefined>();
  // Remote-connect modal: confirm + (auto / manual) login happens HERE on
  // the local page, then a fresh tab is opened with a token already in
  // sessionStorage so the remote SPA never has to render its own LoginPage.
  const [remoteConnect, setRemoteConnect] = useState<{ chain: string[]; label: string } | null>(null);
  // Node details dialog (double click in the directory, overlay button in the graph).
  // The key outlives `open` so the dialog keeps its content while closing.
  const [detailKey, setDetailKey] = useState<string | null>(null);
  const [detailOpen, setDetailOpen] = useState(false);
  const openDetails = (key: string, anchor?: { x: number; y: number }) => {
    setClickPos(anchor);
    setDetailKey(key);
    setDetailOpen(true);
  };
  // The share dialog's node (SELF_KEY or one configured here), kept like the key above.
  const [shareKey, setShareKey] = useState<string | null>(null);
  const [shareOpen, setShareOpen] = useState(false);
  const openShare = (key: string) => { setShareKey(key); setShareOpen(true); };
  // Poll topology every 2s
  useQuery({
    queryKey: ['topology'],
    queryFn: async () => {
      const topo = await api.getTopology();
      setTopology(topo);
      return topo;
    },
    refetchInterval: 2000,
  });

  // Add Node: the button opens the manual form; its secondary action
  // imports a hysteria2:// link. Both animate from the click.
  const at = (e: { clientX: number; clientY: number }) => ({ x: e.clientX, y: e.clientY });
  const openAddNode = (e: { clientX: number; clientY: number }) => {
    setClickPos(at(e));
    setEditingName(null);
    setPunchFor(null);
    setModalOpen(true);
  };
  const openImportLink = (e: { clientX: number; clientY: number }) => {
    setClickPos(at(e));
    setImportOpen(true);
  };

  const handleNestedToggle = useCallback(async (n: TopologyNode, qualifiedPath: string) => {
    const newNested = !n.nested;
    setSyncing(qualifiedPath, newNested);
    try {
      // Use qualifiedPath — backend needs full path for sub-peers
      // e.g. "eeff2f4a/0fb04e6f" maps to Peers["eeff2f4a/0fb04e6f"]
      // SetNested auto-strips self prefix for inbound peers
      await api.setNested(qualifiedPath, newNested);
      queryClient.invalidateQueries({ queryKey: ['topology'] });
    } catch (e: any) {
      toast.error(String(e.message || e));
    } finally {
      setTimeout(() => clearSyncing(qualifiedPath), 3000);
    }
  }, [setSyncing, clearSyncing, queryClient, toast]);

  // Every node of the topology, children after the node they are reached
  // through. A node never stands under itself, and this node (its id and its
  // name) under none; behind a disabled one there is nothing to reach.
  const entries = useMemo<Entry[]>(() => {
    const byName = (a: TopologyNode, b: TopologyNode) => a.name.localeCompare(b.name);
    const out: Entry[] = [];
    const under = (parent: TopologyNode, path: string, depth: number) => {
      const above = new Set([...path.split('/'), node?.node_id, node?.name]);
      for (const c of [...(parent.children || [])].sort(byName)) {
        if (above.has(c.name) || c.name === parent.name) continue;
        const key = `${path}/${c.name}`;
        out.push({ key, n: c, depth });
        if (!c.disabled) under(c, key, depth + 1);
      }
    };
    for (const n of [...topology].sort((a, b) => (a.is_self ? -1 : b.is_self ? 1 : byName(a, b)))) {
      out.push({ key: n.is_self ? SELF_KEY : n.name, n, depth: 0 });
      under(n, n.is_self ? node?.node_id || n.name : n.name, 1);
    }
    return out;
  }, [topology, node?.node_id, node?.name]);

  const latencyCell = (n: TopologyNode, qualifiedPath?: string) => {
    if (qualifiedPath && syncingNodes.has(qualifiedPath)) {
      return <span className="latency latency-sync">{t('nodes.syncing')}</span>;
    }
    if (n.incompatible) return <span className="latency latency-bad">{t('nodes.incompatible')}</span>;
    if (n.conflict) return <span className="latency latency-bad">{t('nodes.conflict')}</span>;
    if (n.unsupported) return <span className="latency latency-bad">{t('nodes.unsupported')}</span>;
    if (n.disabled) return <span className="latency latency-off">{t('nodes.offline')}</span>;
    if (n.is_self) return <span className="latency latency-good">∞</span>;
    // `connected === false` is the authoritative offline flag — set on
    // direct peers when the QUIC link is down, AND on nested sub-peers
    // that the parent reports as offline (post offline-propagation
    // change). Trips before the latency-based heuristics so the row
    // shows "offline" instead of an ambiguous em-dash.
    if (n.connected === false) return <span className="latency latency-off">{t('nodes.offline')}</span>;
    if (n.latency_ms === -1) return <span className="latency latency-off">{t('nodes.offline')}</span>;
    if (n.latency_ms === 0) return <span className="latency latency-na">—</span>;
    return <span className={`latency ${latencyClass(n.latency_ms)}`}>{n.latency_ms}ms</span>;
  };

  const findData = (key: string) => entries.find((x) => x.key === key)?.n;
  const { view } = usePageView('nodes');
  // Every node can be selected; what is done to several at once skips this node.
  const keys = useMemo(() => entries.map((x) => x.key), [entries]);
  const selection = useSelection(keys);
  // Opened with { select } (the logo's menu, the overview): select those
  // nodes once they are there.
  useNavSelect(keys, selection);
  // A click outside the canvas or the list clears a single selection; the blank canvas
  // clears its own.
  const canvasRef = useRef<HTMLDivElement | null>(null);
  useDeselectOnBlankClick(selection, canvasRef);

  const run = async (keys: string[], label: string, op: (key: string) => Promise<unknown>) => {
    try {
      await Promise.all(keys.map(op));
      toast.success(`${label}: ${keys.length}`);
      queryClient.invalidateQueries({ queryKey: ['topology'] });
    } catch (e: any) { toast.error(String(e.message || e)); }
  };
  // a node reached through another keeps its connection and is only not
  // routed to (its full path); one configured here stops connecting
  const setDisabled = (keys: string[], disabled: boolean) => run(keys, t(disabled ? 'app.bulkDisable' : 'app.bulkEnable'),
    (key) => (key.includes('/') ? api.setPeerDisabled(key, disabled) : api.disableClient(key, disabled)));
  const setNestedAll = (keys: string[], nested: boolean) => run(keys, t(nested ? 'nodes.bulkEnableNested' : 'nodes.bulkDisableNested'),
    (key) => api.setNested(key, nested));
  const deleteNodes = async (names: string[]) => {
    const ok = await confirm({
      title: t('app.bulkDelete'), message: names.length === 1 ? t('app.deleteConfirm', { name: names[0] }) : t('app.bulkDeleteConfirm', { count: names.length }),
      danger: true, confirmText: t('app.delete'), cancelText: t('app.cancel'),
    });
    if (ok) run(names, t('app.bulkDelete'), (name) => api.deleteClient(name));
  };
  /** What can be done to one node: in its menu in the directory, and in the bar while it is selected. */
  function nodeActions(n: TopologyNode, key: string): (RowAction | false)[] {
    const from = (el: HTMLElement) => { const r = el.getBoundingClientRect(); setClickPos({ x: r.left + r.width / 2, y: r.top + r.height / 2 }); };
    const share: RowAction = { key: 'share', icon: IconShare2, label: t('share.open'), onClick: (el) => { from(el); openShare(key); } };
    if (n.is_self) return [{ key: 'edit', icon: IconPencil, label: t('app.edit'), onClick: (el) => { from(el); setEditSelfOpen(true); } }, share];
    const selfId = node?.node_id || '';
    const path = selfId && key.startsWith(selfId + '/') ? key.slice(selfId.length + 1) : key;
    const name = path.split('/').pop() || '';
    // reached through the mesh and not a direct peer yet: a hole-punched
    // entry can be added, signalled along this path
    const direct = topology.some((x) => !x.is_self && x.name === name)
      || !!topology.find((x) => x.is_self)?.children?.some((c) => c.name === name);
    const canPunch = path.includes('/') && !direct && name !== node?.name && !n.native;
    const reachable = !n.native && !n.restricted && !n.disabled && n.connected !== false;
    return [
      isOwnNode(n, key) && { key: 'edit', icon: IconPencil, label: t('app.edit'), onClick: (el) => { from(el); setEditingName(key); setPunchFor(null); setModalOpen(true); } },
      // not from inside another node's panel: no further hop from there
      !(window as any).__PROXY__ && !n.native && {
        key: 'remote', icon: IconExternalLink, label: t('nodes.openRemote'), disabled: !reachable,
        onClick: (el) => { from(el); const chain = path.split('/'); setRemoteConnect({ chain, label: chain.join(' / ') }); },
      },
      canPunch && {
        key: 'punch', icon: IconZap, label: t('nodes.punchNode'),
        onClick: (el) => { from(el); setEditingName(null); setPunchFor({ name, signal: path }); setModalOpen(true); },
      },
      { key: 'toggle', icon: IconPower, label: t(n.disabled ? 'app.bulkEnable' : 'app.bulkDisable'), onClick: () => setDisabled([key], !n.disabled) },
      !n.native && !n.incompatible && !n.conflict && {
        key: 'nest', icon: IconNetwork, label: t(n.nested ? 'nodes.bulkDisableNested' : 'nodes.bulkEnableNested'), onClick: () => handleNestedToggle(n, key),
      },
      isOwnNode(n, key) && share,
      isOwnNode(n, key) && { key: 'delete', icon: IconTrash, label: t('app.delete'), danger: true, onClick: () => deleteNodes([key]) },
    ];
  }

  // In the content bar: one selected node's own actions; of several, what
  // they have in common. `more`: the canvas's own secondary controls (⋯ menu).
  const actionsFor = (more?: ReactNode) => {
    const picked = [...selection.selected].map((key) => ({ key, n: findData(key)! })).filter((x) => x.n);
    const peers = picked.filter((x) => !x.n.is_self);
    const own = peers.filter((x) => isOwnNode(x.n, x.key));
    const keys = peers.map((x) => x.key);
    const nested = peers.every((x) => x.n.nested);
    return (
      <SelectionBar count={selection.count} onClear={selection.clear} more={more || undefined}>
        {picked.length === 1
          // the canvas's own card opens the remote panel
          ? <BarActions actions={nodeActions(picked[0].n, picked[0].key).filter((a) => a && a.key !== 'remote')} />
          : (
            <BulkButtons selected={peers} isEnabled={(x) => !x.n.disabled} onToggle={(on) => setDisabled(keys, !on)}
              onDelete={own.length ? () => deleteNodes(own.map((x) => x.key)) : undefined}>
              {peers.length > 0 && <BarButton icon={IconNetwork} active={nested} label={t(nested ? 'nodes.bulkDisableNested' : 'nodes.bulkEnableNested')} onClick={() => setNestedAll(keys, !nested)} testId="bulk-nested" />}
            </BulkButtons>
          )}
      </SelectionBar>
    );
  };

  usePageActions('nodes', [
    { key: 'add', icon: <IconPlus />, label: t('nodes.addNode'), testId: 'add-node-btn', onClick: openAddNode },
    { key: 'link', icon: <IconLink />, label: t('nodes.importTitle'), testId: 'add-node-link', onClick: openImportLink },
    ...ie.actions,
  ]);

  // The directory: every node, children under the node they are reached through.
  const tone = (n: TopologyNode) => (n.is_self ? 'blue' : n.disabled ? 'gray' : n.incompatible || n.conflict || n.unsupported ? 'orange'
    : n.connected === false || n.latency_ms === -1 ? 'red' : 'green');
  /** What is wrong with it, else where it leaves to the Internet, else its address. */
  const subLine = (n: TopologyNode, key: string) => {
    if (syncingNodes.has(key)) return t('nodes.syncing');
    if (n.incompatible || n.conflict || n.unsupported) return <span className="warn">{t(n.incompatible ? 'nodes.incompatible' : n.conflict ? 'nodes.conflict' : 'nodes.unsupported')}</span>;
    if (n.disabled) return t('nodes.disabled');
    if (!n.is_self && (n.connected === false || n.latency_ms === -1)) return <span className="bad">{t('nodes.offline')}</span>;
    const out = [n.egress?.ipv4, n.egress?.ipv6].filter((x) => x?.ok && x.ip).map((x) => x!.ip!);
    if (out.length) {
      return (
        <span title={out.join('\n')} data-testid="egress-ip">
          <PublicIP ip={out[0]} />
          {n.egress_probed && <span className="iface-tag faint" data-testid="egress-probed">{t('nodes.egressProbed')}</span>}
        </span>
      );
    }
    return n.addr ? fmtAddr(n.addr) : '—';
  };
  const marks = (n: TopologyNode) => {
    const lossMin = node?.lossless_min_version;
    const outdated = !!n.version && !!lossMin && !n.incompatible && !versionAtLeast(n.version, lossMin);
    return (
      <>
        {punchBadge(n.name)}
        {n.direction === 'inbound' && !n.is_self && <span className="iface-tag faint">{t('nodes.dirIn')}</span>}
        {n.native && <span className="iface-tag faint">{t('nodes.native')}</span>}
        {n.invisible && <span className="iface-tag faint" title={t('nodes.invisibleTitle')} data-testid="invisible-badge">{t('nodes.invisible')}</span>}
        {n.restricted && <span className="iface-tag faint badge-restricted" title={t('nodes.restrictedTitle')} data-testid="restricted-badge">{t('nodes.restricted')}</span>}
        {/* only a version that needs an update: the details have every node's */}
        {n.version && (outdated || n.incompatible) && (
          <VersionBadge peer version={n.version} compat={n.compat} incompatible={n.incompatible} outdated={outdated}
            title={outdated ? t('nodes.updateForLossless', { v: lossMin }) : undefined} />
        )}
      </>
    );
  };
  const rates = (n: TopologyNode) => (n.tx_rate || n.rx_rate ? (
    <span title={t('nodes.traffic')}><span className="stat-up">↑{fmtRate(n.tx_rate || 0)}</span> <span className="stat-down">↓{fmtRate(n.rx_rate || 0)}</span></span>
  ) : undefined);
  const items = entries.map(({ key, n, depth }) => ({
    key, depth, label: n.name || (n.is_self ? node?.name : '') || key, lead: <Dot tone={tone(n)} />, muted: n.disabled,
    meta: !n.is_self && !n.disabled && n.latency_ms > 0 ? <span className={latencyClass(n.latency_ms)} data-testid="node-latency">{n.latency_ms}ms</span> : undefined,
    tags: marks(n), sub: subLine(n, key), subMeta: rates(n), actions: nodeActions(n, key),
    active: selection.count === 1 && selection.selected.has(key),
    onClick: () => selection.selectKeys([key]),
    onOpen: (el: HTMLElement) => { const r = el.getBoundingClientRect(); openDetails(key, { x: r.left + r.width / 2, y: r.top + r.height / 2 }); },
  }));

  const nameOf = (n: TopologyNode, key: string) => n.name || (n.is_self ? node?.name : '') || key;
  const unusable = (n: TopologyNode) => n.disabled || n.incompatible || n.conflict || n.unsupported || n.connected === false;
  const ips = (n: TopologyNode) => [n.egress?.ipv4, n.egress?.ipv6].filter((x) => x?.ok && x.ip).map((x) => x!.ip!);
  const columns: Column<Entry>[] = [
    {
      key: 'name', title: t('nodes.node'), className: 'col-name', hideable: false, sortValue: ({ n, key }) => nameOf(n, key),
      render: ({ n, key, depth }) => (
        <>
          <span className="name-with-mark"><Dot tone={tone(n)} /><span className="peer-name-cell">{nameOf(n, key)}</span>{marks(n)}</span>
          {/* one reached through others: the way to it */}
          {depth > 1 || (depth === 1 && !topology.some((x) => x.is_self && x.children?.includes(n)))
            ? <span className="peer-addr-sub under-dot">{key.split('/').slice(0, -1).join(' / ')}</span>
            : n.addr && <span className="peer-addr-sub under-dot">{fmtAddr(n.addr)}</span>}
        </>
      ),
    },
    {
      key: 'status', title: t('nodes.status'), width: '110px', sortValue: ({ n }) => (n.is_self ? 0 : unusable(n) || n.latency_ms <= 0 ? null : n.latency_ms),
      render: ({ n, key }) => latencyCell(n, key),
    },
    {
      key: 'egress', title: t('nodes.egressIp'), sortValue: ({ n }) => ipSortKey(ips(n)[0]),
      render: ({ n }) => (ips(n).length
        ? <div className="cell-lines">{ips(n).map((ip) => <PublicIP key={ip} ip={ip} />)}</div>
        : <span className="text-muted">—</span>),
    },
    {
      key: 'version', title: t('nodes.detail.version'), width: '150px', sortValue: ({ n }) => n.version || null,
      render: ({ n }) => <span className="mono text-muted">{n.version || '—'}</span>,
    },
    {
      key: 'traffic', title: t('nodes.traffic'), width: '170px', className: 'col-right', sortValue: ({ n }) => (n.tx_rate || 0) + (n.rx_rate || 0),
      render: ({ n }) => <span className="mono cell-nowrap">{rates(n) ?? <span className="text-muted">—</span>}</span>,
    },
    actionsColumn<Entry>(({ n, key }) => nodeActions(n, key)),
  ];
  const listEl = (
    <Card fill={1} noPadding>
      {actionsFor()}
      <Table id="nodes.list" columns={columns} data={entries} rowKey={(x) => x.key} depth={(x) => x.depth} paginate={false} selection={selection}
        rowClassName={({ n }) => (n.disabled ? 'disabled-row' : undefined)} emptyText={t('app.loading')}
        onRowClick={(x, _i, origin) => openDetails(x.key, origin)} />
    </Card>
  );

  const graphEl = (
    <NodesGraphView
      full
      actions={actionsFor}
      topology={topology}
      selfId={node?.node_id || ''}
      unlocked={unlocked}
      selfName={node?.name}
      selectedQPath={selection.count === 1 ? Array.from(selection.selected)[0] : null}
      selectedQPaths={Array.from(selection.selected)}
      onSelectQPath={(qpath) => {
        selection.clear();
        if (qpath) selection.toggle(qpath);
      }}
      // In proxy mode (already viewing a remote node's UI), no further
      // remote hop: undefined renders the overlay hops as plain text.
      onOpenRemote={(window as any).__PROXY__ ? undefined : (qpath, anchor) => {
        const selfId = node?.node_id || '';
        const chainStr = selfId && qpath.startsWith(selfId + '/') ? qpath.slice(selfId.length + 1) : qpath;
        const chain = chainStr.split('/').filter(Boolean);
        if (chain.length === 0) return;
        if (anchor) setClickPos(anchor);
        setRemoteConnect({ chain, label: chain.join(' / ') });
      }}
      onOpenDetails={openDetails}
    />
  );

  return (
    <div className={view === 'canvas' ? 'hy-topo-full' : 'hy-page'}>
      <AreaList count={topology.length} selection={selection} groups={[{ key: 'nodes', items }]} />
      <div ref={canvasRef} style={{ display: 'contents' }}><ViewPane view={view} selected={selection.selected}>{view === 'canvas' ? graphEl : listEl}</ViewPane></div>

      <NodeModal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        editingName={editingName}
        animateFrom={clickPos}
        punchFor={punchFor}
      />

      <NodeImportModal
        open={importOpen}
        onClose={() => setImportOpen(false)}
        animateFrom={clickPos}
      />
      {ie.modal}

      <EditSelfModal
        open={editSelfOpen}
        onClose={() => setEditSelfOpen(false)}
        animateFrom={clickPos}
      />

      <NodeDetailModal
        open={detailOpen}
        onClose={() => setDetailOpen(false)}
        qpath={detailKey}
        animateFrom={clickPos}
        renderStatus={latencyCell}
        // Already viewing a remote node through the local proxy: no
        // further remote hop from here.
        onRemoteConnect={(window as any).__PROXY__ ? undefined : (chain, anchor) => {
          setDetailOpen(false);
          if (anchor) setClickPos(anchor);
          setRemoteConnect({ chain, label: chain.join(' / ') });
        }}
        onShare={(target, anchor) => {
          setDetailOpen(false);
          setClickPos(anchor);
          openShare(target);
        }}
      />

      <NodeShareModal open={shareOpen} onClose={() => setShareOpen(false)} target={shareKey} animateFrom={clickPos} />

      <RemoteModal
        open={!!remoteConnect}
        onClose={() => setRemoteConnect(null)}
        chain={remoteConnect?.chain ?? []}
        targetLabel={remoteConnect?.label ?? ''}
        animateFrom={clickPos}
      />
    </div>
  );
}
