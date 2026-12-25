import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Card, Button, Input, Toggle, FormGroup, FormGrid, FormStack, Hint,
  useConfirm, useToast,
} from '@hy2scale/ui';
import {
  getStorageSettings, updateStorageSettings, wipeStorage, type StorageKind,
} from '@/api/storage';
import { fmtBytes } from '@/hooks/useFormat';

type Kind = 'logs' | 'audit';

/** Settings → Storage: what this node keeps — logs and audit. */
export default function StorageTab() {
  const { data } = useQuery({ queryKey: ['storageSettings'], queryFn: getStorageSettings });
  return (
    <>
      <KeptCard kind="logs" cur={data?.logs} />
      <KeptCard kind="audit" cur={data?.audit} />
    </>
  );
}

function KeptCard({ kind, cur }: { kind: Kind; cur?: StorageKind }) {
  const { t } = useTranslation();
  const toast = useToast();
  const confirm = useConfirm();
  const qc = useQueryClient();
  const [enabled, setEnabled] = useState(false);
  const [days, setDays] = useState('');
  const [mb, setMb] = useState('');
  const [saving, setSaving] = useState(false);
  // Seed from the server once it answers (and after each save).
  const seed = cur ? `${cur.enabled}/${cur.retention_days}/${cur.max_mb}` : '';
  useEffect(() => {
    if (!cur) return;
    setEnabled(cur.enabled);
    setDays(String(cur.retention_days));
    setMb(String(cur.max_mb));
  }, [seed]); // eslint-disable-line react-hooks/exhaustive-deps

  const save = async (next = enabled) => {
    setSaving(true);
    try {
      await updateStorageSettings({ [kind]: { enabled: next, retention_days: Number(days) || 1, max_mb: Number(mb) || 1 } });
      await qc.invalidateQueries({ queryKey: ['storageSettings'] });
      toast.success(t('storage.saved'));
    } catch (e: any) {
      toast.error(String(e.message || e));
    } finally {
      setSaving(false);
    }
  };
  const wipe = async () => {
    if (!await confirm({ title: t(`storage.${kind}`), message: t(`storage.wipeConfirm.${kind}`), danger: true, confirmText: t('storage.wipe') })) return;
    try {
      await wipeStorage(kind);
      qc.invalidateQueries({ queryKey: ['storageSettings'] });
      toast.success(t('storage.wiped'));
    } catch (e: any) { toast.error(String(e.message || e)); }
  };

  return (
    <Card title={t(`storage.${kind}`)} actions={cur && <span className="muted" data-testid={`storage-${kind}-used`}>{t('storage.used', { size: fmtBytes(cur.used_bytes || 0) })}</span>}>
      <FormStack maxWidth={520}>
        <Hint>{t(`storage.${kind}Hint`)}</Hint>
        <FormGroup label={t('storage.keep')}>
          <Toggle checked={enabled} onChange={(e) => { setEnabled(e.target.checked); save(e.target.checked); }} data-testid={`storage-${kind}-enabled`} />
        </FormGroup>
        <FormGrid>
          <FormGroup label={t('storage.retention')}>
            <Input type="number" min={1} max={3650} value={days} onChange={(e) => setDays(e.target.value)} suffix={t('storage.days')} />
          </FormGroup>
          <FormGroup label={t('storage.maxSize')}>
            <Input type="number" min={1} value={mb} onChange={(e) => setMb(e.target.value)} suffix="MB" />
          </FormGroup>
        </FormGrid>
        {kind === 'audit' && !!cur?.dropped && <div className="storage-warn">{t('storage.dropped', { n: cur.dropped })}</div>}
        <div className="button-row">
          <Button variant="primary" onClick={() => save()} loading={saving}>{t('app.save')}</Button>
          <Button variant="danger" onClick={wipe} disabled={!cur?.used_bytes} data-testid={`storage-${kind}-wipe`}>{t('storage.wipe')}</Button>
        </div>
      </FormStack>
    </Card>
  );
}
