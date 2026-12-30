import { useCallback, useRef, useState, type MouseEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, type UseQueryResult } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { Card, IconEye, IconPencil, IconPlus, IconTrash, Table, Tooltip, actionsColumn, useToast, useSelection, useModalState, type Column } from '@hy2scale/ui';
import { ExitViaCell, exitViaSortValue } from '@/components/ExitViaCell';
import { LiveExitPopover } from '@/components/LiveExitPopover';
import { usePolicySets } from '@/components/users/userKind';
import { AreaList } from '@/shell/area';
import { exitFacet, useFacets } from '@/shell/facets';
import { usePageFilter } from '@/store/searchScope';
import SelectionBar from '@/shell/SelectionBar';
import { usePageActions } from '@/store/barActions';
import { useNavSelect } from '@/hooks/useNavSelect';
import { useImportExport } from '@/components/ImportExport';
import { BulkButtons, pickSelected } from '@/components/SelectionActions';
import { useBulkAction } from '@/hooks/useBulkAction';
import { ListScope } from '@/hooks/useDeselectOnBlankClick';
import * as api from '@/api';
import type { WireGuardPeer } from '@/api';
import WgServerCard from './WgServerCard';
import WgPeerModal from './WgPeerModal';
import WgPeerConfigModal, { type WgPeerConfig } from './WgPeerConfigModal';
import { nextPeerIP } from './wgAddr';
import { boldMarkup } from '@/utils/richText';
import { useShareHost } from '@/hooks/useShareHost';

/** Endpoints → WireGuard: server settings and its peers. */
export default function WireGuardTab() {
  const wgQ = useQuery({ queryKey: ['wireguard'], queryFn: api.getWireGuard });
  return <WireGuardPanels wgQ={wgQ} />;
}

function WireGuardPanels({ wgQ }: { wgQ: UseQueryResult<api.WireGuardConfig> }) {
  const { t } = useTranslation();
  const ie = useImportExport('wg-peers');
  const toast = useToast();
  const peers = wgQ.data?.peers || [];

  // Server addresses as typed (new peers get the next free host of each).
  const serverAddr = useRef({ v4: '', v6: '' });
  const onAddress = useCallback((v4: string, v6: string) => { serverAddr.current = { v4, v6 }; }, []);

  const edit = useModalState<WireGuardPeer | null>();
  const config = useModalState<WgPeerConfig>();

  const sets = usePolicySets();
  const navigate = useNavigate();
  const setName = (id: string) => sets.find((s) => s.id === id)?.name || id;

  const [q, setQ] = useState('');
  usePageFilter(q, setQ);
  const words = q.trim().toLowerCase();
  const found = words ? peers.filter((p) => [p.name, p.allowed_ips].some((x) => x?.toLowerCase().includes(words))) : peers;
  const { shown, groups } = useFacets(found, [
    exitFacet(t('wg.peerExitVia'), found, (p) => {
      if (p.exit_policy) return [{ key: `set:${p.exit_policy}`, label: setName(p.exit_policy) }];
      const to = exitViaSortValue(p.exit_via, p.exit_paths);
      return [to ? { key: `to:${to}`, label: to } : { key: 'direct', label: t('audit.exitKind.direct') }];
    }),
  ], t('wg.title'));
  const selection = useSelection(shown.map((p) => p.name));
  useNavSelect(shown.map((p) => p.name), selection);
  const selected = pickSelected(shown, selection.selected, (p) => p.name);
  const bulk = useBulkAction(['wireguard']);
  const bulkDelete = () => bulk(selection.selected, (name) => api.deleteWGPeer(name), {
    label: t('app.bulkDelete'),
    confirm: { title: t('app.bulkDelete'), message: t('app.bulkDeleteConfirm', { count: selection.count }), confirmText: t('app.delete'), danger: true },
  });

  const shareHost = useShareHost();
  const showConfig = useCallback(async (name: string, from?: MouseEvent | { x: number; y: number }) => {
    try {
      // [Peer] Endpoint: the node's public host (Settings → Network)
      const res = await api.getWGPeerConfig(name, shareHost);
      const text = await (res as any).text();
      let qr = '';
      try {
        const qrRes = await api.getWGQR(text);
        qr = URL.createObjectURL(await (qrRes as any).blob());
      } catch { /* no QR */ }
      config.show({ name, text, qr }, from);
    } catch (e: any) { toast.error(String(e.message || e)); }
  }, [toast, config.show, shareHost]);

  const suggestIPs = () => [nextPeerIP(serverAddr.current.v4, peers), nextPeerIP(serverAddr.current.v6, peers)].filter(Boolean).join(', ');

  const peerColumns: Column<WireGuardPeer>[] = [
    {
      key: 'name', title: t('wg.peerName'), width: '120px', sortValue: (p) => p.name, render: (p) => (
        <a href="#" className="peer-link peer-name-cell" onClick={(e) => { e.preventDefault(); showConfig(p.name, e); }}>{p.name}</a>
      ),
    },
    {
      key: 'exit', title: t('wg.peerExitVia'),
      sortValue: (p) => (p.exit_policy ? setName(p.exit_policy) : exitViaSortValue(p.exit_via, p.exit_paths)),
      render: (p) => p.exit_policy ? (
        // a policy set: its name opens it on the Rules page; the hover shows
        // where the peer's live connections go
        <span className="cell-small user-exit-policy" data-testid="wg-exit-policy">
          <Tooltip content={<LiveExitPopover query={{ wg: p.name }} />}>
            <a className="user-exit-set" data-set={p.exit_policy}
              onClick={(e) => { e.stopPropagation(); navigate('/rules', { state: { openSet: p.exit_policy } }); }}>{setName(p.exit_policy)}</a>
          </Tooltip>
        </span>
      ) : <ExitViaCell exitVia={p.exit_via || ''} exitPaths={p.exit_paths} exitMode={p.exit_mode} live={{ wg: p.name }} />,
    },
    { key: 'ips', title: t('wg.peerAllowedIPs'), width: '130px', sortValue: (p) => (p.allowed_ips || '').split(',')[0].trim() || null, render: (p) => <span className="mono">{p.allowed_ips}</span> },
    { key: 'ka', title: t('wg.ka'), width: '50px', sortValue: (p) => p.keepalive || null, render: (p) => <>{p.keepalive || '—'}</> },
    actionsColumn<WireGuardPeer>((p) => [
      { key: 'config', icon: IconEye, label: t('wg.showConfig'), onClick: (el) => { const r = el.getBoundingClientRect(); showConfig(p.name, { x: r.left + r.width / 2, y: r.top + r.height / 2 }); } },
      { key: 'edit', icon: IconPencil, label: t('app.edit'), onClick: (el) => edit.show(p, el) },
      { key: 'delete', icon: IconTrash, label: t('app.delete'), danger: true, onClick: () => bulk(new Set([p.name]), (name) => api.deleteWGPeer(name), {
        label: t('app.delete'),
        confirm: { title: t('app.delete'), message: t('app.deleteConfirm', { name: p.name }), confirmText: t('app.delete'), danger: true },
      }) },
    ]),
  ];

  usePageActions('endpoints', [
    { key: 'add', icon: <IconPlus />, label: t('wg.addPeer'), testId: 'wg-add-peer', onClick: (e) => edit.show(null, e) },
    ...ie.actions,
  ]);

  return (
    <div className="wg-panels">
      <AreaList count={shown.length} groups={groups} />
      <WgServerCard wgQ={wgQ} onAddress={onAddress} noActions={selection.count > 0} />
      <SelectionBar count={selection.count} onClear={selection.clear}>
        <BulkButtons selected={selected} onDelete={bulkDelete} />
      </SelectionBar>

      <Card fill={1} title={t('wg.peers')} count={shown.length} noPadding>
        <ListScope selection={selection}>
          <Table
            id="wg.peers"
            columns={peerColumns}
            data={shown}
            rowKey={(p) => p.name}
            emptyText={boldMarkup(t('wg.noPeers'))}
            selection={selection}
            onRowClick={(p, _i, origin) => showConfig(p.name, origin)}
          />
        </ListScope>
      </Card>

      <WgPeerModal {...edit.modalProps} editing={edit.data ?? null} suggestIPs={suggestIPs} />
      <WgPeerConfigModal {...config.modalProps} config={config.data}
        onEdit={(name, from) => {
          const p = peers.find((x) => x.name === name);
          if (!p) return;
          config.close();
          edit.show(p, from);
        }} />
      {ie.modal}
    </div>
  );
}
