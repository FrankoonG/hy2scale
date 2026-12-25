import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueryClient } from '@tanstack/react-query';
import { Modal, Button, Input, Textarea, FormGroup, FormStack, useToast } from '@hy2scale/ui';
import { useDialogInit } from '@/hooks/useFormInit';
import { createMeshNetwork, joinMeshNetwork } from '@/api/mesh';

interface Props {
  open: boolean;
  onClose: () => void;
  animateFrom?: { x: number; y: number };
  /** create a network, or join one by invite */
  mode: 'create' | 'join';
}

export default function MeshAddModal({ open, onClose, animateFrom, mode }: Props) {
  const { t } = useTranslation();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [name, setName] = useState('');
  const [range, setRange] = useState('');
  const [invite, setInvite] = useState('');
  const [saving, setSaving] = useState(false);

  useDialogInit(open, null, () => { setName(''); setRange(''); setInvite(''); });

  const save = async () => {
    if (mode === 'create' && !name.trim()) { toast.error(t('mesh.nameRequired')); return; }
    if (mode === 'join' && !invite.trim()) { toast.error(t('mesh.inviteRequired')); return; }
    setSaving(true);
    try {
      if (mode === 'create') await createMeshNetwork(name.trim(), range.trim());
      else await joinMeshNetwork(invite.trim());
      toast.success(t(mode === 'create' ? 'mesh.created' : 'mesh.joined'));
      queryClient.invalidateQueries({ queryKey: ['mesh'] });
      onClose();
    } catch (e: any) { toast.error(String(e.message || e)); }
    finally { setSaving(false); }
  };

  return (
    <Modal
      open={open} onClose={onClose} animateFrom={animateFrom}
      title={t(mode === 'create' ? 'mesh.createTitle' : 'mesh.joinTitle')}
      footer={
        <>
          <Button onClick={onClose}>{t('app.cancel')}</Button>
          <Button variant="primary" onClick={save} loading={saving} data-testid="mesh-add-save">
            {t(mode === 'create' ? 'mesh.create' : 'mesh.join')}
          </Button>
        </>
      }
    >
      <FormStack>
        {mode === 'create' ? (
          <>
            <FormGroup label={t('mesh.name')} required>
              <Input value={name} onChange={(e) => setName(e.target.value)} data-testid="mesh-name" />
            </FormGroup>
            <FormGroup label={t('mesh.ipv4Range')}>
              <Input value={range} onChange={(e) => setRange(e.target.value)} placeholder={t('mesh.ipv4RangeAuto')} className="mono" data-testid="mesh-range" />
            </FormGroup>
          </>
        ) : (
          <FormGroup label={t('mesh.invite')} required>
            <Textarea value={invite} onChange={(e) => setInvite(e.target.value)} rows={4} className="mono" data-testid="mesh-invite" />
          </FormGroup>
        )}
      </FormStack>
    </Modal>
  );
}
