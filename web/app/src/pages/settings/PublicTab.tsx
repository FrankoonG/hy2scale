import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Button, Card, FormGroup, FormStack, Input, Select, Toggle, useToast } from '@hy2scale/ui';
import type { SystemForm } from './forms';
import GeoIPCard from './GeoIPCard';
import {
  getRendezvous, refreshPublicList, setMeshPublic, setNeverPublic, setRendezvousKind, type Rendezvous, type RendezvousKind,
} from '@/api/mesh';

/** The kinds of service with a switch of their own (STUN and GitHub are not shown). */
const KINDS: RendezvousKind[] = ['dht', 'nostr', 'mqtt'];

/**
 * Settings → Public services: what this node takes from outside services.
 * The services come from the project's list and are not listed here.
 */
export default function PublicTab({ sys }: { sys: SystemForm }) {
  return (
    <>
      <PublicIPCard sys={sys} />
      <GeoIPCard />
      <Rendezvous />
    </>
  );
}

/** Public IP detection (the servers come from the project's list). */
function PublicIPCard({ sys }: { sys: SystemForm }) {
  const { t } = useTranslation();
  const { v, set } = sys;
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
        <Button variant="primary" className="align-start" onClick={() => sys.save('public')} loading={sys.saving === 'public'} data-testid="public-ip-save">{t('app.save')}</Button>
      </FormStack>
    </Card>
  );
}

/** Public rendezvous for member networks, and the list in use. */
function Rendezvous() {
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const { data, error } = useQuery<Rendezvous>({ queryKey: ['rendezvous'], queryFn: getRendezvous, refetchInterval: 10000, retry: false });
  const [checking, setChecking] = useState(false);

  const refresh = () => qc.invalidateQueries({ queryKey: ['rendezvous'] });
  const fail = (e: unknown) => toast.error(String((e as Error).message || e));
  const run = (p: Promise<unknown>) => p.then(refresh).catch(fail);
  const when = (v: string | null) => (v ? new Date(v).toLocaleString() : '—');

  if (error && !data) return <Card title={t('pub.title')}><div className="hy-empty">{t('pub.unavailable')}</div></Card>;
  if (!data) return null;
  const list = data.github;
  return (
    <Card title={t('pub.title')} actions={
      <label className="pub-switch">{t('pub.use')}
        <Toggle size="sm" checked={!data.never_public} aria-label={t('pub.use')} data-testid="pub-use"
          onChange={(e) => run(setNeverPublic(!e.target.checked))} /></label>
    }>
      <div className="pub-summary">{t(data.never_public ? 'pub.offSummary' : 'pub.onSummary')}</div>
      <div className="pub-networks" data-testid="pub-kinds">
        <span className="text-muted">{t('pub.services')}</span>
        {KINDS.map((k) => {
          const v = data.kinds?.find((x) => x.kind === k);
          if (!v || v.count === 0) return null;
          return (
            <label key={k} className="pub-switch" title={v.locked ? t('pub.needsPermission') : undefined}>{t(`pub.kind.${k}`)}
              <Toggle size="sm" checked={v.enabled} disabled={v.locked || data.never_public} aria-label={t(`pub.kind.${k}`)} data-testid={`pub-kind-${k}`}
                onChange={(e) => run(setRendezvousKind(k, e.target.checked))} /></label>
          );
        })}
      </div>
      {data.networks.length > 0 && (
        <div className="pub-networks">
          <span className="text-muted">{t('pub.networks')}</span>
          {data.networks.map((n) => (
            <label key={n.id} className="pub-switch">{n.name}
              <Toggle size="sm" checked={n.public} disabled={data.never_public} aria-label={n.name} data-testid={`pub-net-${n.id}`}
                onChange={(e) => run(setMeshPublic(n.id, e.target.checked))} /></label>
          ))}
        </div>
      )}
      <div className="pub-list" data-testid="pub-list-state">
        <span>{t(`pub.source.${list.source}`)}</span>
        {list.sequence > 0 && <span className="text-muted">{t('pub.listState', { sequence: list.sequence, expires: when(list.expires) })}</span>}
        {list.last_check && <span className="text-muted">{t('pub.lastCheck', { time: when(list.last_check) })}</span>}
        {list.local_error && <span className="pub-error" title={list.local_error}>{t('pub.localInvalid')}</span>}
        {list.error && !list.local_error && <span className="pub-error" title={list.error}>{t('pub.checkFailed')}</span>}
        <Button size="sm" loading={checking} data-testid="pub-list-check" onClick={async () => {
          setChecking(true);
          try { await refreshPublicList(); toast.success(t('pub.listChecked')); } catch (e) { fail(e); } finally { setChecking(false); refresh(); }
        }}>{t('pub.checkNow')}</Button>
      </div>
    </Card>
  );
}
