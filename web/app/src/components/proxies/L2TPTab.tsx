import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Input, Toggle, FormGroup, FormGrid, FormStack, Hint, useToast } from '@hy2scale/ui';
import * as api from '@/api';
import { useServerForm } from '@/hooks/useFormInit';
import { SaveActions } from '@/shell/ContentActions';
import VPNStatus from './VPNStatus';

export default function L2TPTab() {
  const { t } = useTranslation();
  const toast = useToast();
  const queryClient = useQueryClient();

  const l2tpQ = useQuery({ queryKey: ['l2tp'], queryFn: api.getL2TP, refetchInterval: 5000 });
  const l2tp = l2tpQ.data;

  const [enabled, setEnabled] = useState(false);
  const [pool, setPool] = useState('');
  const [psk, setPsk] = useState('');
  const [mtu, setMtu] = useState('1280');
  const [loading, setLoading] = useState(false);

  // Seed once from the first fetch; refetches must not revert unsaved edits.
  const form = useServerForm(l2tpQ, (d) => {
    const l2tp = d;
    if (l2tp) {
      setEnabled(l2tp.enabled);
      setPool(l2tp.pool || '');
      setPsk(l2tp.psk || '');
      setMtu(String(l2tp.mtu || 1280));
    }
  }, { enabled, pool, psk, mtu });

  const handleSave = async (): Promise<boolean> => {
    if (!pool || !psk) {
      toast.error(t('l2tp.poolPskRequired'));
      return false;
    }
    setLoading(true);
    try {
      await api.updateL2TP({ enabled, pool, psk, mtu: parseInt(mtu) || 1280 });
      toast.success(t('l2tp.saved'));
      form.resync();
      queryClient.invalidateQueries({ queryKey: ['l2tp'] });
      return true;
    } catch (e: any) {
      toast.error(String(e.message || e));
      return false;
    } finally {
      setLoading(false);
    }
  };

  return (
    <Card fill={1} title={<>{t('l2tp.title')} <VPNStatus running={l2tp?.running} connected={l2tp?.connected} /></>}>
      <SaveActions dirty={form.dirty} saving={loading} onSave={handleSave} onRevert={form.revert} />
      <FormStack maxWidth={500}>
        <FormGroup label={t('app.enabled')}>
          <Toggle checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        </FormGroup>
        <FormGrid>
          <FormGroup label={t('l2tp.pool')} required>
            <Input value={pool} onChange={(e) => setPool(e.target.value)} placeholder="10.10.0.0/24" />
          </FormGroup>
          <FormGroup label={t('l2tp.ipsecPsk')} required>
            <Input value={psk} onChange={(e) => setPsk(e.target.value)} />
          </FormGroup>
          <FormGroup label={t('l2tp.mtu')}>
            <Input type="number" value={mtu} onChange={(e) => setMtu(e.target.value)} />
          </FormGroup>
        </FormGrid>
        <Hint>{t('l2tp.desc')}</Hint>
      </FormStack>
    </Card>
  );
}
