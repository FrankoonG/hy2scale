import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { Card, Button, Input, Toggle, Select, FormGroup, FormStack, SectionDivider } from '@hy2scale/ui';
import * as api from '@/api';
import type { WebForm } from './forms';

/** Settings → Web: the admin UI's own listener (it also serves subscriptions). */
export default function WebTab({ web }: { web: WebForm }) {
  const { t } = useTranslation();
  const { data: certs = [] } = useQuery({ queryKey: ['certs'], queryFn: api.getCerts });
  const certOptions = [
    { value: '', label: t('settings.httpsCertDefault') },
    ...certs.map((c) => ({ value: c.id, label: c.name || c.id })),
  ];
  return (
    <Card fill={1} title={t('settings.webUi')}>
      <FormStack maxWidth={440}>
        <FormGroup label={t('settings.listenAddress')}>
          <Input value={web.listen} onChange={(e) => web.setListen(e.target.value)} placeholder=":5565" />
        </FormGroup>
        <FormGroup label={t('settings.basePath')} hint={t('settings.restartRequired')}>
          <Input value={web.basePath} onChange={(e) => web.setBasePath(e.target.value)} placeholder="/scale" />
        </FormGroup>
        <FormGroup label={t('settings.forceHttps')}>
          {/* always on */}
          <Toggle checked disabled readOnly data-testid="web-force-https" />
        </FormGroup>
        <FormGroup label={t('settings.httpsCert')}>
          <Select value={web.httpsCertId} onChange={(e) => web.setHttpsCertId(e.target.value)} options={certOptions} />
        </FormGroup>
        <FormGroup label={t('settings.sessionTimeout')}>
          <Input type="number" value={web.sessionTimeout} onChange={(e) => web.setSessionTimeout(e.target.value)} suffix="h" />
        </FormGroup>
        <FormGroup label={t('settings.subViaNodes')}>
          <Toggle checked={web.subViaNodes} onChange={(e) => web.setSubViaNodes(e.target.checked)} data-testid="web-sub-via-nodes" />
        </FormGroup>
        <FormGroup label={t('settings.subHTTP')}>
          <Toggle checked={web.subHTTP} onChange={(e) => web.setSubHTTP(e.target.checked)} data-testid="web-sub-http" />
        </FormGroup>
        <FormGroup label={t('settings.remoteAccessPorts')}>
          <Input className="mono" value={web.raPorts} onChange={(e) => web.setRaPorts(e.target.value)} placeholder={t('settings.remoteAccessPortsAny')} data-testid="web-ra-ports" />
        </FormGroup>

        <SectionDivider>User Self-Service Portal</SectionDivider>
        <FormGroup label="Enable User Portal" hint="Separate listener where VPN/proxy users log in with their own credentials to view quota, expiry, devices, and links">
          <Toggle checked={web.portalEnabled} onChange={(e) => web.setPortalEnabled(e.target.checked)} data-testid="web-portal-enabled" />
        </FormGroup>
        {web.portalEnabled && (
          <>
            <FormGroup label="Portal Listen Address" hint="Separate port from the admin panel (e.g. 0.0.0.0:8443)">
              <Input className="mono" value={web.portalListen} onChange={(e) => web.setPortalListen(e.target.value)} placeholder="0.0.0.0:8443" data-testid="web-portal-listen" />
            </FormGroup>
            <FormGroup label="Portal Domain (optional)" hint="If set, requests must match this Host header (e.g. user.example.com)">
              <Input value={web.portalDomain} onChange={(e) => web.setPortalDomain(e.target.value)} placeholder="user.example.com" data-testid="web-portal-domain" />
            </FormGroup>
            <FormGroup label="Portal Base Path (optional)" hint="e.g. / or /portal">
              <Input value={web.portalBasePath} onChange={(e) => web.setPortalBasePath(e.target.value)} placeholder="/" data-testid="web-portal-base-path" />
            </FormGroup>
            <FormGroup label="Portal TLS Certificate">
              <Select value={web.portalCertId} onChange={(e) => web.setPortalCertId(e.target.value)} options={certOptions} />
            </FormGroup>
          </>
        )}

        <Button variant="primary" className="align-start" onClick={web.save} loading={web.saving}>{t('app.save')}</Button>
      </FormStack>
    </Card>
  );
}
