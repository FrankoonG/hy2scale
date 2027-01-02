import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Input, Select, Toggle, FormGroup, FormStack, FormRow, Hint, useToast } from '@hy2scale/ui';
import * as api from '@/api';
import { useServerForm } from '@/hooks/useFormInit';
import { SaveActions } from '@/shell/ContentActions';

export default function SSTab() {
  const { t } = useTranslation();
  const toast = useToast();
  const queryClient = useQueryClient();

  const ssQ = useQuery({ queryKey: ['ss'], queryFn: api.getSS });

  // Default to "0.0.0.0:8388" so the form is submittable on a fresh
  // install — same rationale as Socks5Tab/HttpTab: an empty listen
  // would silently persist an unrunnable proxy.
  const [enabled, setEnabled] = useState(false);
  const [listen, setListen] = useState('0.0.0.0:8388');
  const [method, setMethod] = useState('aes-256-gcm');
  const [loading, setLoading] = useState(false);

  // Seed once from the first fetch; refetches must not revert unsaved edits.
  const form = useServerForm(ssQ, (d) => {
    const ss = d;
    if (ss) {
      setEnabled(ss.enabled);
      setListen(ss.listen || '0.0.0.0:8388');
      setMethod(ss.method || 'aes-256-gcm');
    }
  }, { enabled, listen, method });

  const handleSave = async (): Promise<boolean> => {
    setLoading(true);
    try {
      await api.updateSS({ listen, enabled, method });
      toast.success(t('ss.saved'));
      form.resync();
      queryClient.invalidateQueries({ queryKey: ['ss'] });
      return true;
    } catch (e: any) {
      toast.error(String(e.message || e));
      return false;
    } finally {
      setLoading(false);
    }
  };

  return (
    <Card fill={1} title={t('ss.title')}>
      <SaveActions dirty={form.dirty} saving={loading} onSave={handleSave} onRevert={form.revert} />
      <FormStack maxWidth={400}>
        <FormRow>
          <FormGroup label={t('app.enabled')}>
            <Toggle offset checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          </FormGroup>
          <FormGroup label={t('ss.listen')} required>
            <Input value={listen} onChange={(e) => setListen(e.target.value)} placeholder="0.0.0.0:8388" />
          </FormGroup>
        </FormRow>
        <FormGroup label={t('ss.method')}>
          <Select
            value={method}
            onChange={(e) => setMethod(e.target.value)}
            options={[
              { value: 'aes-128-gcm', label: 'aes-128-gcm' },
              { value: 'aes-256-gcm', label: 'aes-256-gcm' },
              { value: 'chacha20-ietf-poly1305', label: 'chacha20-ietf-poly1305' },
              { value: '2022-blake3-aes-128-gcm', label: '2022-blake3-aes-128-gcm' },
              { value: '2022-blake3-aes-256-gcm', label: '2022-blake3-aes-256-gcm' },
              { value: 'none', label: t('ss.methodNone') },
            ]}
          />
        </FormGroup>
        <Hint>{t('ss.desc')}</Hint>
      </FormStack>
    </Card>
  );
}
