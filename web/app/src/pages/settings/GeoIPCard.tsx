import { useEffect, useRef, useState, type DragEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueryClient } from '@tanstack/react-query';
import clsx from 'clsx';
import {
  Badge, Button, Card, IconButton, IconRefreshCw, IconTrash, IconUpload, Progress, Table, Toggle, Tooltip, actionsColumn,
  useConfirm, useToast, type Column,
} from '@hy2scale/ui';
import {
  deleteGeoDatabase, enableAllGeo, getGeoStatus, setGeoEntry, updateGeoNow, uploadGeoDatabase, type GeoEntry, type GeoStatus,
} from '@/api/storage';
import { useGeoStatus, clearGeoCache, geoBusy } from '@/hooks/useGeo';
import { fmtBytes } from '@/hooks/useFormat';

const NAME: Record<string, string> = {
  'dbip-city': 'DB-IP City Lite', 'iplocate-country': 'IPLocate Country', 'dbip-asn': 'DB-IP ASN Lite', 'iplocate-asn': 'IPLocate ASN',
};
const ACCEPT = '.mmdb,.gz,.tgz';

/** A file on its way to the node: the last row of the list. */
interface Sending { id: 'sending'; name: string; pct: number }
type Row = GeoEntry | Sending;
const isSending = (r: Row): r is Sending => r.id === 'sending';

/**
 * The GeoIP databases as one list: those kept up to date from their
 * publishers, each with a switch, then the uploaded ones. Of each type the
 * topmost that is on and has its file is used.
 */
export default function GeoIPCard() {
  const { t } = useTranslation();
  const toast = useToast();
  const confirm = useConfirm();
  const qc = useQueryClient();
  const { data: status } = useGeoStatus(true);
  const entries = status?.entries ?? [];
  const pick = useRef<HTMLInputElement>(null);
  const [sending, setSending] = useState<Sending | null>(null);
  const [switching, setSwitching] = useState('');
  const [over, setOver] = useState(false);

  // another database in use: what was looked up may be different now
  const inUse = (status?.databases ?? []).map((d) => `${d.kind} ${d.source} ${d.type} ${d.build}`).join('\n');
  const before = useRef<string | null>(null);
  useEffect(() => {
    if (!status) return;
    if (before.current !== null && before.current !== inUse) {
      clearGeoCache();
      qc.invalidateQueries({ queryKey: ['geoPlaces'] });
    }
    before.current = inUse;
  }, [inUse, !status]); // eslint-disable-line react-hooks/exhaustive-deps

  const nameOf = (id: string) => NAME[id] ?? (entries.find((e) => e.id === id)?.type || id);
  const fail = (e: unknown) => { toast.error(String((e as Error).message || e)); };
  const show = (s: GeoStatus) => qc.setQueryData(['geoStatus'], s);
  const reload = async () => { const s = await getGeoStatus(); show(s); return s; };

  const turn = async (id: string, set: () => Promise<GeoStatus>) => {
    setSwitching(id);
    try {
      await qc.cancelQueries({ queryKey: ['geoStatus'] });
      show(await set());
    } catch (err) { fail(err); } finally { setSwitching(''); }
  };
  const update = (id?: string) => updateGeoNow(id).then(reload).catch(fail);
  const upload = async (file?: File) => {
    if (!file || sending) return;
    setSending({ id: 'sending', name: file.name, pct: 0 });
    try {
      const r = await uploadGeoDatabase(file, (pct) => setSending({ id: 'sending', name: file.name, pct }));
      const by = (await reload()).entries?.find((e) => e.id === r.kind)?.covered_by;
      toast.success(by ? t('storage.geoUploadedStandby', { type: r.type, name: nameOf(by) }) : t('storage.geoUploaded', { type: r.type }));
    } catch (err) { fail(err); } finally { setSending(null); }
  };
  const remove = async (e: GeoEntry) => {
    if (!await confirm({ title: t('storage.geoip'), message: t('storage.geoDeleteConfirm', { type: e.auto ? nameOf(e.id) : e.type }), danger: true, confirmText: t('app.delete') })) return;
    await deleteGeoDatabase(e.id).then(reload).catch(fail);
  };

  const state = (r: Row) => {
    if (isSending(r)) {
      return r.pct < 100
        ? <Bar pct={r.pct} text={`${Math.floor(r.pct)}%`} />
        : <span className="muted">{t('storage.geoState.checking')}</span>;
    }
    if (r.state === 'downloading') {
      const done = fmtBytes(r.done ?? 0);
      return <Bar pct={r.total ? ((r.done ?? 0) / r.total) * 100 : undefined} text={r.total ? `${done} / ${fmtBytes(r.total)}` : done} />;
    }
    const tip = [
      r.error,
      r.last_check && t('storage.geoLastCheck', { time: new Date(r.last_check).toLocaleString() }),
      r.last_update && t('storage.geoLastUpdate', { time: new Date(r.last_update).toLocaleString() }),
    ].filter(Boolean);
    const failed = !!r.error && (r.state === 'active' || r.state === 'missing');
    return (
      <Tooltip content={tip.length > 0 && tip.map((x) => <div key={x as string}>{x}</div>)}>
        <span className="geo-state">
          {!(failed && r.state === 'missing') && (
            <Badge variant={r.state === 'active' ? 'green' : r.state === 'waiting' || r.state === 'checking' ? 'blue' : 'muted'}>{t(`storage.geoState.${r.state}`)}</Badge>
          )}
          {failed && <Badge variant={r.state === 'active' ? 'orange' : 'red'}>{t(r.state === 'active' ? 'storage.geoUpdateFailed' : 'storage.geoDownloadFailed')}</Badge>}
          {r.covered_by && <span className="geo-by">{t('storage.geoUses', { name: nameOf(r.covered_by) })}</span>}
        </span>
      </Tooltip>
    );
  };

  const columns: Column<Row>[] = [
    {
      key: 'name', title: t('storage.geoName'), hideable: false, render: (r) => (
        <>
          <b>{isSending(r) ? r.name : r.auto ? nameOf(r.id) : r.type}</b>
          <span className="peer-addr-sub">{t(!isSending(r) && r.auto ? 'storage.geoAutomatic' : 'storage.geoOwn')}</span>
        </>
      ),
    },
    { key: 'kind', title: t('storage.geoType'), className: 'geo-col-more', render: (r) => !isSending(r) && <Badge variant="blue">{t(`storage.geoKind.${r.kind}`)}</Badge> },
    { key: 'build', title: t('storage.geoBuild'), className: 'geo-col-more', render: (r) => <span>{!isSending(r) && r.build ? new Date(r.build).toLocaleDateString() : '—'}</span> },
    { key: 'size', title: t('storage.geoSize'), className: 'geo-col-more', render: (r) => <span>{!isSending(r) && r.size ? fmtBytes(r.size) : '—'}</span> },
    { key: 'state', title: t('storage.geoStatus'), className: 'geo-col-state', render: (r) => <span data-testid={`geo-state-${r.id}`}>{state(r)}</span> },
    {
      key: 'on', title: t('storage.geoOn'), className: 'geo-col-on', hideable: false, render: (r) => !isSending(r) && r.auto && (
        <Toggle size="sm" checked={r.enabled} disabled={switching !== ''} aria-label={nameOf(r.id)} data-testid={`geo-on-${r.id}`}
          onChange={(e) => { const on = e.target.checked; turn(r.id, () => setGeoEntry(r.id, on)); }} />
      ),
    },
    actionsColumn<Row>((r) => (isSending(r) ? [] : [
      r.auto && { key: 'update', icon: IconRefreshCw, label: t('storage.geoUpdate'), disabled: !r.enabled || r.state === 'standby' || geoBusyEntry(r), onClick: () => update(r.id) },
      // an automatic one is deleted only while it is off: on, it would be fetched again
      { key: 'delete', icon: IconTrash, label: t('app.delete'), danger: true, disabled: r.auto && (r.enabled || !r.size), onClick: () => remove(r) },
    ])),
  ];

  const drop = {
    onDragOver: (e: DragEvent) => { if (e.dataTransfer.types.includes('Files')) { e.preventDefault(); setOver(true); } },
    onDragLeave: (e: DragEvent) => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setOver(false); },
    onDrop: (e: DragEvent) => { e.preventDefault(); setOver(false); upload(e.dataTransfer.files[0]); },
  };

  return (
    <div className={clsx('geo-list', over && 'over')} data-testid="geo-dbs" {...drop}>
      <Card
        title={t('storage.geoip')}
        noPadding
        actions={(
          <>
            <IconButton icon={IconUpload} label={`${t('storage.geoUpload')} (.mmdb, .mmdb.gz, .tar.gz)`} disabled={!!sending} onClick={() => pick.current?.click()} data-testid="geo-upload" />
            <IconButton icon={IconRefreshCw} label={t('storage.geoCheckNow')} disabled={!entries.some((e) => e.auto && e.enabled) || geoBusy(status)} onClick={() => update()} data-testid="geo-check" />
          </>
        )}
      >
        <input ref={pick} type="file" accept={ACCEPT} hidden data-testid="geo-file"
          onChange={(e) => { upload(e.target.files?.[0]); e.target.value = ''; }} />
        {status && !status.available && !sending && !entries.some((e) => e.auto && e.enabled) && (
          <div className="geo-start" data-testid="geo-start">
            <span>{t('storage.geoNoneOn')}</span>
            <Button size="sm" variant="primary" loading={switching === 'all'} onClick={() => turn('all', enableAllGeo)} data-testid="geo-all">{t('storage.geoEnableAll')}</Button>
          </div>
        )}
        <Table<Row>
          id="geoip"
          columns={columns}
          data={sending ? [...entries, sending] : entries}
          rowKey={(r) => r.id}
          rowClassName={(r) => (!isSending(r) && (!r.enabled || (!r.size && !geoBusyEntry(r))) ? 'disabled-row' : undefined)}
          paginate={false}
        />
      </Card>
    </div>
  );
}

const geoBusyEntry = (e: GeoEntry) => e.state === 'waiting' || e.state === 'checking' || e.state === 'downloading';

/** How far a transfer is; pct undefined: its size is not known. */
function Bar({ pct, text }: { pct?: number; text: string }) {
  return <span className="geo-bar">{pct !== undefined && <Progress value={pct} />}<span>{text}</span></span>;
}
