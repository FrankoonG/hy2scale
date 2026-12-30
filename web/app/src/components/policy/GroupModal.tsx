import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueryClient } from '@tanstack/react-query';
import { Button, FormGroup, Input, Modal, useToast } from '@hy2scale/ui';
import { createGroup, updateGroup, type RuleGroup } from '@/api/policy';
import { useDialogInit } from '@/hooks/useFormInit';

/** Names a new rule group, or renames one. */
export default function GroupModal({ open, onClose, animateFrom, editing, taken }: {
  open: boolean; onClose: () => void; animateFrom?: { x: number; y: number };
  editing: RuleGroup | null;
  /** the names in use */
  taken: string[];
}) {
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const [name, setName] = useState('');
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  useDialogInit(open, editing?.id ?? 'new', () => { setName(editing?.name ?? ''); setError(''); });

  const submit = async () => {
    const nm = name.trim();
    if (!nm) { setError(t('policy.nameRequired')); return; }
    if (nm !== editing?.name && taken.includes(nm)) { setError(t('policy.nameTaken')); return; }
    setSaving(true);
    try {
      if (editing) await updateGroup(editing.id, { name: nm }); else await createGroup(nm);
      await qc.invalidateQueries({ queryKey: ['policy'] });
      toast.success(t('policy.saved'));
      onClose();
    } catch (e: any) {
      setError(String(e?.message || e));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal open={open} onClose={onClose} animateFrom={animateFrom} title={t(editing ? 'policy.group.rename' : 'policy.group.new')}
      footer={(
        <>
          <Button onClick={onClose}>{t('app.cancel')}</Button>
          <Button variant="primary" onClick={submit} loading={saving} data-testid="group-save">{t('app.save')}</Button>
        </>
      )}>
      <FormGroup label={t('policy.name')} error={error || undefined}>
        <Input value={name} autoFocus onChange={(e) => { setName(e.target.value); setError(''); }}
          onKeyDown={(e) => { if (e.key === 'Enter') void submit(); }} data-testid="group-name" />
      </FormGroup>
    </Modal>
  );
}
