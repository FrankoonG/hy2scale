import { useEffect, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Button, Card, FormGrid, FormGroup, FormStack, Hint, IconSettings, IconTrash, Input, Modal, Toggle, useConfirm, useToast } from '@hy2scale/ui';
import { getStorageSettings, updateStorageSettings, wipeStorage, type StorageKind } from '@/api/storage';
import { fmtBytes } from '@/hooks/useFormat';
import { BarButton } from '@/shell/BarButton';
import { ContentActions, SaveActions } from '@/shell/ContentActions';
import type { BarAction } from '@/store/barActions';
import type { StoredFeature } from './FeatureGate';

const useStorage = () => useQuery({ queryKey: ['storageSettings'], queryFn: getStorageSettings });

/**
 * Whether, how long and how much this node keeps of logs or audit records:
 * the fields, and the actions (Save applies them all, the switch included).
 */
function useStorageForm(kind: StoredFeature, cur?: StorageKind) {
  const { t } = useTranslation();
  const toast = useToast();
  const confirm = useConfirm();
  const qc = useQueryClient();
  // start from what the server said (no flash in a dialog opened later)
  const [enabled, setEnabled] = useState(() => !!cur?.enabled);
  const [days, setDays] = useState(() => (cur ? String(cur.retention_days) : ''));
  const [mb, setMb] = useState(() => (cur ? String(cur.max_mb) : ''));
  const [saving, setSaving] = useState(false);
  // Seed from the server once it answers (and after each save).
  const seed = cur ? `${cur.enabled}/${cur.retention_days}/${cur.max_mb}` : '';
  useEffect(() => {
    if (!cur) return;
    setEnabled(cur.enabled);
    setDays(String(cur.retention_days));
    setMb(String(cur.max_mb));
  }, [seed]); // eslint-disable-line react-hooks/exhaustive-deps

  const dirty = !!cur && (enabled !== cur.enabled || days !== String(cur.retention_days) || mb !== String(cur.max_mb));
  const revert = () => {
    if (!cur) return;
    setEnabled(cur.enabled);
    setDays(String(cur.retention_days));
    setMb(String(cur.max_mb));
  };

  const save = async (): Promise<boolean> => {
    setSaving(true);
    try {
      await updateStorageSettings({ [kind]: { enabled, retention_days: Number(days) || 1, max_mb: Number(mb) || 1 } });
      await qc.invalidateQueries({ queryKey: ['storageSettings'] });
      toast.success(t('storage.saved'));
      return true;
    } catch (e: any) {
      toast.error(String(e.message || e));
      return false;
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

  const fields = (
    <FormStack maxWidth={520}>
      <Hint>{t(`storage.${kind}Hint`)}</Hint>
      <FormGroup label={t('storage.keep')}>
        <Toggle checked={enabled} onChange={(e) => setEnabled(e.target.checked)} data-testid={`storage-${kind}-enabled`} />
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
    </FormStack>
  );
  const saveButton = <Button variant="primary" onClick={save} loading={saving} disabled={!dirty} data-testid={`storage-${kind}-save`}>{t('app.save')}</Button>;
  const wipeButton = <Button variant="danger" onClick={wipe} disabled={!cur?.used_bytes} data-testid={`storage-${kind}-wipe`}>{t('storage.wipe')}</Button>;
  return { fields, saveButton, wipeButton, dirty, saving, save, revert, wipe };
}

function Used({ cur }: { cur?: StorageKind }) {
  const { t } = useTranslation();
  return cur ? <span className="muted" data-testid="storage-used">{t('storage.used', { size: fmtBytes(cur.used_bytes || 0) })}</span> : null;
}

/** The storage settings of logs or audit as a card (the page while it is off). */
export function StorageCard({ kind }: { kind: StoredFeature }) {
  const { t } = useTranslation();
  const cur = useStorage().data?.[kind];
  const f = useStorageForm(kind, cur);
  return (
    <Card title={t(`storage.${kind}`)} actions={<Used cur={cur} />}>
      {f.fields}
      <ContentActions><BarButton icon={IconTrash} label={t('storage.wipe')} danger onClick={f.wipe} disabled={!cur?.used_bytes} testId={`storage-${kind}-wipe`} /></ContentActions>
      <SaveActions dirty={f.dirty} saving={f.saving} onSave={f.save} onRevert={f.revert} testId={`storage-${kind}-save`} />
    </Card>
  );
}

/** The storage settings of logs or audit as a page action, and their dialog. */
export function useStorageDialog(kind: StoredFeature): { action: BarAction; dialog: ReactNode } {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  // a new form for every opening, seeded from the server (unsaved edits go)
  const [opening, setOpening] = useState(0);
  return {
    action: {
      key: 'storage', icon: <IconSettings />, label: t('storage.openSettings'), testId: `storage-${kind}-open`,
      onClick: () => { setOpening((n) => n + 1); setOpen(true); },
    },
    dialog: <StorageDialog key={opening} kind={kind} open={open} onClose={() => setOpen(false)} />,
  };
}

/** The same settings in a dialog, the actions in its footer. */
function StorageDialog({ kind, open, onClose }: { kind: StoredFeature; open: boolean; onClose: () => void }) {
  const { t } = useTranslation();
  const cur = useStorage().data?.[kind];
  const f = useStorageForm(kind, cur);
  return (
    <Modal open={open} onClose={onClose}
      title={<>{t('storage.openSettings')} <Used cur={cur} /></>}
      footer={<>
        {f.wipeButton}
        <span className="spacer" />
        <Button onClick={onClose}>{t('app.close')}</Button>
        {f.saveButton}
      </>}>
      {f.fields}
    </Modal>
  );
}
