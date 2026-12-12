import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Badge, Button, Card, FormGroup, FormStack, Input, Modal, Select, Table, Toggle, useConfirm, useToast, type Column,
} from '@hy2scale/ui';
import { OrderedList } from '@/components/OrderedList';
import type { SystemForm } from './forms';
import GeoIPCard from './GeoIPCard';
import {
  addRendezvousEndpoint, getRendezvous, refreshPublicList, removeRendezvousEndpoint, setMeshPublic, setNeverPublic, setRendezvousEndpoint,
  type GitHubAddress, type Rendezvous, type RendezvousEndpoint, type RendezvousKind,
} from '@/api/mesh';

const KINDS: RendezvousKind[] = ['dht', 'nostr', 'mqtt', 'stun'];

/** Settings → Public services: every outside service this node relies on. */
export default function PublicTab({ sys }: { sys: SystemForm }) {
  return (
    <>
      <PublicIPCard sys={sys} />
      <GeoIPCard />
      <Rendezvous />
    </>
  );
}

/** Public IP detection (STUN and HTTPS lookup services). */
function PublicIPCard({ sys }: { sys: SystemForm }) {
  const { t } = useTranslation();
  const { v, set } = sys;
  const { data } = useQuery<Rendezvous>({ queryKey: ['rendezvous'], queryFn: getRendezvous, retry: false });
  const listed = data?.ip_servers ?? [];
  return (
    <Card title={t('settings.publicIp')}>
      <FormStack maxWidth={400}>
        <FormGroup label={t('settings.publicIpMethod')}>
          <Select
            value={v.public_method}
            onChange={(e) => set('public_method', e.target.value === 'peer+public' ? 'peer+public' : 'public')}
            options={[
              { value: 'public', label: t('settings.publicIpMethodPublic') },
              { value: 'peer+public', label: t('settings.publicIpMethodPeer') },
            ]}
          />
        </FormGroup>
        <FormGroup label={t('settings.publicIpInterval')}>
          <Input type="number" min={60} value={v.public_interval} onChange={(e) => set('public_interval', e.target.value)} suffix="s" data-testid="public-ip-interval" />
        </FormGroup>
        <FormGroup label={t('settings.publicIpServers')} hint={t('settings.publicIpServersHint')}>
          <OrderedList items={v.public_servers} onChange={(items) => set('public_servers', items)} options={[]}
            placeholder="stun:host:3478 / https://..." addLabel={t('settings.publicIpAddServer')}
            deleteTitle={t('app.delete')} testId="public-ip-servers" />
          {listed.length > 0 && (
            <div className="pub-defaults" data-testid="public-ip-defaults">
              <span className="text-muted">{t('pub.listDefaults')}</span>
              {listed.map((x) => <code key={x}>{x}</code>)}
            </div>
          )}
        </FormGroup>
        <Button variant="primary" className="align-start" onClick={() => sys.save('public')} loading={sys.saving === 'public'} data-testid="public-ip-save">{t('app.save')}</Button>
      </FormStack>
    </Card>
  );
}

/**
 * Public rendezvous: services that help members of client networks find each
 * other when they share no hy2scale node. Endpoints whose operators have not
 * allowed this use stay off in release builds.
 */
function Rendezvous() {
  const { t } = useTranslation();
  const toast = useToast();
  const confirm = useConfirm();
  const qc = useQueryClient();
  const { data, error } = useQuery<Rendezvous>({ queryKey: ['rendezvous'], queryFn: getRendezvous, refetchInterval: 10000, retry: false });
  const [adding, setAdding] = useState<'nostr' | 'mqtt' | null>(null);
  const [address, setAddress] = useState('');
  const [busy, setBusy] = useState(false);

  const refresh = () => qc.invalidateQueries({ queryKey: ['rendezvous'] });
  const fail = (e: unknown) => toast.error(String((e as Error).message || e));
  const run = (p: Promise<unknown>) => p.then(refresh).catch(fail);
  const release = data?.permission_mode !== 'dev';
  const locked = (e: RendezvousEndpoint) => (e.status === 'needs_permission' && release) || !!e.denied;

  const health = (e: RendezvousEndpoint) => {
    if (!e.enabled || data?.never_public) return <span className="text-muted">—</span>;
    if (!e.health) return <span className="text-muted">{t('pub.health.unused')}</span>;
    if (e.health.error) return <span className="pub-error" title={e.health.error}>{t('pub.health.failing')}</span>;
    return <span className="mono">{e.health.latency_ms != null ? `${e.health.latency_ms} ms` : t('pub.health.ok')}</span>;
  };
  const columns: Column<RendezvousEndpoint>[] = [
    { key: 'address', title: t('pub.endpoint'), sortValue: (e) => e.address, render: (e) => (
      <span className="pub-endpoint"><code>{e.address}</code>{e.custom && <Badge variant="muted">{t('pub.custom')}</Badge>}</span>
    ) },
    { key: 'status', title: t('pub.status'), render: (e) => (e.denied
      ? <Badge variant="red">{t('pub.denied')}</Badge>
      : e.status === 'allowed' ? <Badge variant="green">{t('pub.allowed')}</Badge>
        : <Badge variant="orange">{t('pub.needsPermission')}</Badge>) },
    { key: 'health', title: t('pub.health.title'), render: health },
    { key: 'last', title: t('pub.lastOk'), defaultHidden: true,
      render: (e) => (e.health?.last_ok ? <span className="mono">{new Date(e.health.last_ok).toLocaleTimeString()}</span> : '—') },
    { key: 'enabled', title: t('pub.enabled'), render: (e) => (
      <span className="pub-toggle" title={locked(e) ? t(e.denied ? 'pub.deniedHint' : 'pub.needsPermissionHint') : undefined}>
        <Toggle size="sm" checked={e.enabled && !locked(e)} disabled={locked(e) || data?.never_public}
          aria-label={e.address} data-testid={`pub-enable-${e.id}`}
          onChange={(ev) => run(setRendezvousEndpoint(e.id, ev.target.checked))} />
        {e.custom && (
          <Button size="sm" variant="ghost" data-testid={`pub-remove-${e.id}`} onClick={async () => {
            if (await confirm({ title: t('pub.remove'), message: t('pub.removeConfirm', { address: e.address }), danger: true, confirmText: t('pub.remove') })) {
              run(removeRendezvousEndpoint(e.id));
            }
          }}>{t('pub.remove')}</Button>
        )}
      </span>
    ) },
  ];

  const save = async () => {
    if (!adding || !address.trim() || busy) return;
    setBusy(true);
    try { await addRendezvousEndpoint(adding, address.trim()); setAdding(null); setAddress(''); await refresh(); } catch (e) { fail(e); } finally { setBusy(false); }
  };

  const endpoints = data?.endpoints ?? [];
  const networks = data?.networks ?? [];

  return (
    <>
      {error && !data && <Card title={t('pub.title')}><div className="hy-empty">{t('pub.unavailable')}</div></Card>}
      {data && (
        <>
          <Card title={t('pub.title')} actions={
            <label className="pub-switch">{t('pub.use')}
              <Toggle size="sm" checked={!data.never_public} aria-label={t('pub.use')} data-testid="pub-use"
                onChange={(e) => run(setNeverPublic(!e.target.checked))} /></label>
          }>
            <div className="pub-summary">
              <span>{t(data.never_public ? 'pub.offSummary' : 'pub.onSummary')}</span>
              <Badge variant={release ? 'muted' : 'orange'}>{t(release ? 'pub.release' : 'pub.dev')}</Badge>
            </div>
            {networks.length > 0 && (
              <div className="pub-networks">
                <span className="text-muted">{t('pub.networks')}</span>
                {networks.map((n) => (
                  <label key={n.id} className="pub-switch">{n.name}
                    <Toggle size="sm" checked={n.public} disabled={data.never_public} aria-label={n.name} data-testid={`pub-net-${n.id}`}
                      onChange={(e) => run(setMeshPublic(n.id, e.target.checked))} /></label>
                ))}
              </div>
            )}
          </Card>

          <GitHubCard data={data} onRefresh={async () => {
            try { await refreshPublicList(); toast.success(t('pub.listChecked')); } catch (e) { fail(e); } finally { refresh(); }
          }} />

          {KINDS.map((k) => {
            const rows = endpoints.filter((e) => e.kind === k);
            return (
              <Card key={k} title={t(`pub.kind.${k}`)} count={rows.length} noPadding
                actions={(k === 'nostr' || k === 'mqtt') && (
                  <Button size="sm" data-testid={`pub-add-${k}`} onClick={() => { setAddress(''); setAdding(k); }}>{t('pub.add')}</Button>
                )}>
                <div className="pub-hint">{t(`pub.kindHint.${k}`)}</div>
                <Table id={`pub-${k}`} columns={columns} paginate={false} rowKey={(e) => e.id} data={rows} emptyText={t('pub.none')} />
              </Card>
            );
          })}
        </>
      )}

      <Modal open={adding !== null} onClose={() => { if (!busy) setAdding(null); }}
        title={adding ? `${t('pub.add')} · ${t(`pub.kind.${adding}`)}` : ''}
        footer={<>
          <Button disabled={busy} onClick={() => setAdding(null)}>{t('app.cancel')}</Button>
          <Button variant="primary" loading={busy} onClick={save} data-testid="pub-add-save">{t('pub.add')}</Button>
        </>}>
        <FormStack>
          <FormGroup label={t('pub.address')} hint={t(adding === 'mqtt' ? 'pub.mqttHint' : 'pub.nostrHint')}>
            <Input value={address} onChange={(e) => setAddress(e.target.value)} className="mono" autoFocus data-testid="pub-address"
              placeholder={adding === 'mqtt' ? 'mqtts://broker.example:8883' : 'wss://relay.example'}
              onKeyDown={(e) => { if (e.key === 'Enter') save(); }} />
          </FormGroup>
        </FormStack>
      </Modal>
    </>
  );
}

/** GitHub: where the public-services list and releases are fetched from. */
function GitHubCard({ data, onRefresh }: { data: Rendezvous; onRefresh: () => Promise<void> }) {
  const { t } = useTranslation();
  const [busy, setBusy] = useState(false);
  const gh = data.github;
  const when = (v: string | null) => (v ? new Date(v).toLocaleString() : '—');
  // an error older than another address's success is from an earlier check
  const newestOK = (group: GitHubAddress[]) => Math.max(0, ...group.map((a) => (a.health?.last_ok ? Date.parse(a.health.last_ok) : 0)));
  const columns = (origin: string, group: GitHubAddress[]): Column<GitHubAddress>[] => [
    { key: 'address', title: t('pub.endpoint'), render: (a) => (
      <span className="pub-endpoint"><code>{a.origin ? origin : a.address}</code>{a.origin && <Badge variant="muted">{t('pub.origin')}</Badge>}</span>
    ) },
    { key: 'health', title: t('pub.health.title'), render: (a) => {
      if (!a.health) return <span className="text-muted">{t('pub.health.unused')}</span>;
      if (a.health.error) {
        const checked = a.health.checked ? Date.parse(a.health.checked) : 0;
        return checked < newestOK(group)
          ? <span className="text-muted" title={a.health.error}>{t('pub.health.stale')}</span>
          : <span className="pub-error" title={a.health.error}>{t('pub.health.failing')}</span>;
      }
      return <span className="mono">{a.health.latency_ms != null ? `${a.health.latency_ms} ms` : t('pub.health.ok')}</span>;
    } },
    { key: 'last', title: t('pub.lastOk'), render: (a) => (a.health?.last_ok ? <span className="mono">{new Date(a.health.last_ok).toLocaleTimeString()}</span> : '—') },
  ];
  return (
    <Card title={t('pub.kind.github')} count={gh.raw.length + gh.release.length} noPadding
      actions={<Button size="sm" loading={busy} data-testid="pub-list-check"
        onClick={async () => { setBusy(true); try { await onRefresh(); } finally { setBusy(false); } }}>{t('pub.checkNow')}</Button>}>
      <div className="pub-hint" data-testid="pub-list-state">
        {t(`pub.source.${gh.source}`)}
        {gh.sequence > 0 && <> · {t('pub.listState', { sequence: gh.sequence, expires: when(gh.expires) })}</>}
        {gh.local_error && <> · <span className="pub-error" title={gh.local_error}>{t('pub.localInvalid')}</span></>}
        {gh.last_check && <> · {t('pub.lastCheck', { time: when(gh.last_check) })}</>}
        {gh.error && <> · <span className="pub-error" title={gh.error}>{t('pub.health.failing')}</span></>}
      </div>
      <div className="pub-sub">{t('pub.githubRaw')}</div>
      <Table id="pub-github-raw" columns={columns('raw.githubusercontent.com', gh.raw)} paginate={false} rowKey={(a) => a.address} data={gh.raw} emptyText={t('pub.none')} />
      <div className="pub-sub">{t('pub.githubRelease')}</div>
      <Table id="pub-github-release" columns={columns('github.com', gh.release)} paginate={false} rowKey={(a) => a.address} data={gh.release} emptyText={t('pub.none')} />
    </Card>
  );
}
