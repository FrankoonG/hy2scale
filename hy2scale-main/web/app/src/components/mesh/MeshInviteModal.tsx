import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Modal, Button, Select, Textarea, Toggle, FormGroup, FormStack, useToast } from '@hy2scale/ui';
import { useDialogInit } from '@/hooks/useFormInit';
import { meshInvite, type InviteExpiry } from '@/api/mesh';
import { copyToClipboard } from '@/utils/clipboard';

interface Props {
  open: boolean;
  onClose: () => void;
  animateFrom?: { x: number; y: number };
  network: string;
}

const EXPIRY: InviteExpiry[] = ['1h', '24h', '7d', 'never'];

export default function MeshInviteModal({ open, onClose, animateFrom, network }: Props) {
  const { t } = useTranslation();
  const toast = useToast();
  const [expires, setExpires] = useState<InviteExpiry>('24h');
  const [approval, setApproval] = useState(false);
  const [token, setToken] = useState('');
  const [busy, setBusy] = useState(false);

  useDialogInit(open, null, () => { setExpires('24h'); setApproval(false); setToken(''); });

  const issue = async () => {
    setBusy(true);
    try { setToken((await meshInvite(network, expires, approval)).invite); }
    catch (e: any) { toast.error(String(e.message || e)); }
    finally { setBusy(false); }
  };
  const copy = async () => {
    if (await copyToClipboard(token)) toast.success(t('app.copied'));
  };

  return (
    <Modal
      open={open} onClose={onClose} animateFrom={animateFrom} title={t('mesh.inviteTitle')}
      footer={
        <>
          <Button onClick={onClose}>{t('app.close')}</Button>
          {token
            ? <Button variant="primary" onClick={copy} data-testid="mesh-invite-copy">{t('mesh.copy')}</Button>
            : <Button variant="primary" onClick={issue} loading={busy} data-testid="mesh-invite-issue">{t('mesh.issueInvite')}</Button>}
        </>
      }
    >
      <FormStack>
        <FormGroup label={t('mesh.expires')}>
          <Select value={expires} disabled={!!token} onChange={(e) => setExpires(e.target.value as InviteExpiry)}
            options={EXPIRY.map((x) => ({ value: x, label: t(`mesh.expiry.${x}`) }))} />
        </FormGroup>
        <FormGroup label={t('mesh.requireApproval')}>
          <Toggle checked={approval} disabled={!!token} onChange={(e) => setApproval(e.target.checked)} data-testid="mesh-invite-approval" />
        </FormGroup>
        {token && (
          <FormGroup label={t('mesh.invite')}>
            <Textarea value={token} readOnly rows={4} className="mono" onFocus={(e) => e.currentTarget.select()} data-testid="mesh-invite-token" />
          </FormGroup>
        )}
      </FormStack>
    </Modal>
  );
}
