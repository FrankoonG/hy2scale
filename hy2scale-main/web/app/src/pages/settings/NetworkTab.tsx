import { useTranslation } from 'react-i18next';
import { Card, Button, Input, Toggle, FormGroup, FormStack, SectionDivider } from '@hy2scale/ui';
import type { UISettings } from '@/api';
import type { SystemForm } from './forms';

/** Settings → Network: relaying, hole punching, shared users, path grace, public IP detection. */
export default function NetworkTab({ sys, settings }: { sys: SystemForm; settings?: UISettings }) {
  const { t } = useTranslation();
  const { v, set } = sys;
  const st = settings?.mdns_state;
  const lanStatus = st === 'on' && settings?.mdns_claimed ? t('settings.lanNameOn', { name: settings.mdns_claimed })
    : st ? t(`settings.lanNameState.${st}`) : undefined;
  return (
    <Card fill={1} title={t('settings.network')}>
      <FormStack maxWidth={480} gap={18}>
        <FormGroup label={t('settings.relayPassthrough')} hint={t('settings.relayPassthroughDesc')}>
          <Toggle checked={v.relay_admin_passthrough} onChange={(e) => set('relay_admin_passthrough', e.target.checked)} />
        </FormGroup>
        <FormGroup label={t('settings.acceptPunch')} hint={t('settings.acceptPunchDesc')}>
          <Toggle checked={v.accept_punch} onChange={(e) => set('accept_punch', e.target.checked)} data-testid="accept-punch" />
        </FormGroup>
        <FormGroup label={t('settings.punchPortmap')} hint={t('settings.punchPortmapDesc')}>
          <Toggle checked={v.punch_portmap} onChange={(e) => set('punch_portmap', e.target.checked)} data-testid="punch-portmap" />
        </FormGroup>
        <FormGroup label={t('settings.punchBirthday')} hint={t('settings.punchBirthdayDesc')}>
          <Toggle checked={v.punch_birthday} onChange={(e) => set('punch_birthday', e.target.checked)} data-testid="punch-birthday-node" />
        </FormGroup>
        <FormGroup label={t('settings.derp')} hint={t('settings.derpDesc')}>
          <Toggle checked={v.derp} onChange={(e) => set('derp', e.target.checked)} data-testid="derp" />
        </FormGroup>
        <FormGroup label={t('settings.acceptSharedUsers')} hint={t('settings.acceptSharedUsersDesc')}>
          <Toggle checked={v.accept_shared_users} onChange={(e) => set('accept_shared_users', e.target.checked)} data-testid="accept-shared-users" />
        </FormGroup>
        <FormGroup label={t('settings.pathLossGrace')} hint={t('settings.pathLossGraceDesc')}>
          <Input type="number" min={3} max={300} suffix="s" value={v.path_loss_grace_s}
            onChange={(e) => set('path_loss_grace_s', e.target.value)} />
        </FormGroup>

        <SectionDivider>Local Destinations &amp; NAT</SectionDivider>
        <FormGroup label="Allow local IPv4 destinations (NAT)" hint="Permit routing to private/local IPv4 ranges (10/8, 172.16/12, 192.168/16, 100.64/10, 127/8, etc.) without blocking them so they can be NAT'd.">
          <Toggle checked={v.allow_local_dest} onChange={(e) => set('allow_local_dest', e.target.checked)} data-testid="allow-local-dest" />
        </FormGroup>
        <FormGroup label="Block local IPv6 destinations" hint="Always block loopback, ULA, link-local, and multicast IPv6 ranges (::1, fc00::/7, fe80::/10, ff00::/8, ::).">
          <Toggle checked={v.block_local_ipv6} onChange={(e) => set('block_local_ipv6', e.target.checked)} data-testid="block-local-ipv6" />
        </FormGroup>

        <SectionDivider>{t('settings.publicHostSection')}</SectionDivider>
        <FormGroup label={t('settings.publicHost')} hint={t('settings.publicHostHint')}>
          <Input value={v.public_host} onChange={(e) => set('public_host', e.target.value)}
            placeholder={settings?.public_host_detected || t('settings.publicHostNone')} data-testid="public-host" />
        </FormGroup>
        <FormGroup label={t('settings.lanName')} hint={lanStatus}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <Toggle checked={v.mdns_enabled} onChange={(e) => set('mdns_enabled', e.target.checked)} data-testid="mdns-enabled" />
            <div style={{ flex: 1, minWidth: 0 }}>
              <Input value={v.mdns_name} onChange={(e) => set('mdns_name', e.target.value.toLowerCase())}
                placeholder={settings?.mdns_label || ''} suffix=".local" disabled={!v.mdns_enabled} data-testid="mdns-name" />
            </div>
          </div>
        </FormGroup>

        <Button variant="primary" className="align-start" onClick={() => sys.save('network')} loading={sys.saving === 'network'}>{t('app.save')}</Button>
      </FormStack>
    </Card>
  );
}
