import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Input, Select, Toggle, FormGroup, FormGrid, FormStack, Hint, useToast } from '@hy2scale/ui';
import { exitPathToApi, apiToExitPath, type ExitPathValue } from '@/components/ExitPathList';
import ExitChoice from '@/components/policy/ExitChoice';
import * as api from '@/api';
import { useServerForm } from '@/hooks/useFormInit';
import { SaveActions } from '@/shell/ContentActions';
import VPNStatus from './VPNStatus';

export default function IKEv2Tab() {
  const { t } = useTranslation();
  const toast = useToast();
  const queryClient = useQueryClient();

  const ikev2Q = useQuery({ queryKey: ['ikev2'], queryFn: api.getIKEv2, refetchInterval: 5000 });
  const ikev2 = ikev2Q.data;
  const { data: certs = [] } = useQuery({ queryKey: ['certs'], queryFn: api.getCerts });

  const [enabled, setEnabled] = useState(false);
  const [mode, setMode] = useState<'mschapv2' | 'psk'>('mschapv2');
  const [pool, setPool] = useState('');
  const [pool6, setPool6] = useState('');
  const [certId, setCertId] = useState('');
  const [psk, setPsk] = useState('');
  const [pskUserMode, setPskUserMode] = useState(false);
  const [localId, setLocalId] = useState('');
  const [mtu, setMtu] = useState('1400');
  const [exitPath, setExitPath] = useState<ExitPathValue>({ paths: [''], mode: '' });
  const [exitPolicy, setExitPolicy] = useState('');
  const [loading, setLoading] = useState(false);

  // Seed once from the first fetch; refetches must not revert unsaved edits.
  const form = useServerForm(ikev2Q, (d) => {
    const ikev2 = d;
    if (ikev2) {
      setEnabled(ikev2.enabled);
      setMode(ikev2.mode || 'mschapv2');
      setPool(ikev2.pool || '');
      setPool6(ikev2.pool6 || '');
      setCertId(ikev2.cert_id || '');
      setPsk(ikev2.psk || '');
      setPskUserMode(!!ikev2.psk_user_mode);
      setLocalId(ikev2.local_id || '');
      setMtu(String(ikev2.mtu || 1400));
      setExitPath(apiToExitPath(ikev2.default_exit, ikev2.default_exit_paths, ikev2.default_exit_mode, ikev2.default_exit_quality, ikev2.default_exit_iface, ikev2.default_exit_expand));
      setExitPolicy(ikev2.default_exit_policy || '');
    }
  }, { enabled, mode, pool, pool6, certId, psk, pskUserMode, localId, mtu, exitPath, exitPolicy });

  const handleSave = async (): Promise<boolean> => {
    if (!pool) { toast.error(t('ikev2.poolRequired')); return false; }
    if (mode === 'mschapv2' && !certId) { toast.error(t('ikev2.certRequired')); return false; }
    if (mode === 'psk' && !psk) { toast.error(t('ikev2.pskRequired')); return false; }

    setLoading(true);
    try {
      const exitData = mode === 'psk' ? exitPathToApi(exitPath) : {};
      await api.updateIKEv2({
        enabled, mode, pool, pool6: pool6.trim(), cert_id: certId, psk, local_id: localId, psk_user_mode: pskUserMode,
        mtu: parseInt(mtu) || 1400,
        default_exit: (exitData as any).exit_via || '',
        default_exit_paths: (exitData as any).exit_paths,
        default_exit_mode: (exitData as any).exit_mode,
        default_exit_quality: (exitData as any).exit_quality,
        default_exit_iface: (exitData as any).exit_iface,
        default_exit_expand: (exitData as any).exit_expand,
        default_exit_policy: mode === 'psk' ? exitPolicy : undefined,
      } as any);
      toast.success(t('ikev2.saved'));
      form.resync();
      queryClient.invalidateQueries({ queryKey: ['ikev2'] });
      return true;
    } catch (e: any) {
      toast.error(String(e.message || e));
      return false;
    } finally {
      setLoading(false);
    }
  };

  const certOptions = [
    { value: '', label: t('ikev2.selectCert') },
    ...certs.filter((c) => c.key_file).map((c) => ({
      value: c.id, label: `${c.name || c.id} ${t(c.is_ca ? 'nodes.certTagCa' : 'nodes.certTagLeaf')}`,
    })),
  ];
  const cert = mode === 'mschapv2' ? certs.find((c) => c.id === certId) : undefined;
  const ownCert = !!cert && !cert.is_ca;

  return (
    <Card fill={1} title={<>{t('ikev2.title')} <VPNStatus running={ikev2?.running} connected={ikev2?.connected} /></>}>
      <SaveActions dirty={form.dirty} saving={loading} onSave={handleSave} onRevert={form.revert} />
      <FormStack maxWidth={450}>
        <FormGrid>
          <FormGroup label={t('ikev2.mode')}>
            <Select
              value={mode}
              onChange={(e) => setMode(e.target.value as any)}
              options={[
                { value: 'mschapv2', label: t('ikev2.modeMschapv2') },
                { value: 'psk', label: t('ikev2.modePsk') },
              ]}
            />
          </FormGroup>
          <FormGroup label={t('app.enabled')}>
            <Toggle checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          </FormGroup>
        </FormGrid>

        <FormGroup label={t('ikev2.localId')}>
          <Input value={localId} onChange={(e) => setLocalId(e.target.value)} placeholder={t(ownCert ? 'ikev2.localIdCertHint' : 'ikev2.localIdHint')} />
        </FormGroup>

        <FormGroup label={t('ikev2.pool')} required>
          <Input value={pool} onChange={(e) => setPool(e.target.value)} placeholder="192.168.26.1/24" />
        </FormGroup>

        <FormGroup label={t('ikev2.pool6')}>
          <Input value={pool6} onChange={(e) => setPool6(e.target.value)} placeholder="fd00:10:10::1/64" />
        </FormGroup>

        <FormGroup label={t('ikev2.mtu')}>
          <Input type="number" value={mtu} onChange={(e) => setMtu(e.target.value)} placeholder="1400" />
        </FormGroup>

        {mode === 'mschapv2' ? (
          <>
            <FormGroup label={t('ikev2.cert')} required>
              <Select value={certId} onChange={(e) => setCertId(e.target.value)} options={certOptions} />
            </FormGroup>
            <Hint>{t(ownCert ? 'ikev2.certOwnDesc' : 'ikev2.certDesc')}</Hint>
          </>
        ) : (
          <>
            <FormGroup label={t('ikev2.psk')} required>
              <Input value={psk} onChange={(e) => setPsk(e.target.value)} />
            </FormGroup>
            <FormGroup label={t('ikev2.pskUserMode')}>
              <Toggle checked={pskUserMode} onChange={(e) => setPskUserMode(e.target.checked)} data-testid="psk-user-mode" />
            </FormGroup>
            {pskUserMode ? (
              <Hint>{t('ikev2.pskUserModeDesc')}</Hint>
            ) : (
              <>
                <ExitChoice policy={exitPolicy} onPolicy={setExitPolicy} exit={exitPath} onExit={setExitPath} label={t('ikev2.defaultExit')} />
                <Hint>{t('ikev2.pskDesc')}</Hint>
              </>
            )}
          </>
        )}

      </FormStack>
    </Card>
  );
}
