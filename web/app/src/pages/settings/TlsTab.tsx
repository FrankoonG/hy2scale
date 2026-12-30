import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useAskedOpen, useNavSelect } from '@/hooks/useNavSelect';
import { useQuery } from '@tanstack/react-query';
import { Card, Badge, IconPencil, IconPlus, IconShieldCheck, IconTrash, Table, actionsColumn, useSelection, useModalState, type Column } from '@hy2scale/ui';
import { usePageFilter } from '@/store/searchScope';
import SelectionBar from '@/shell/SelectionBar';
import { usePageActions } from '@/store/barActions';
import CertModal from '@/components/CertModal';
import CaModal from '@/components/CaModal';
import { BulkButtons, pickSelected } from '@/components/SelectionActions';
import { useBulkAction } from '@/hooks/useBulkAction';
import { ListScope } from '@/hooks/useDeselectOnBlankClick';
import { isPast } from '@/utils/date';
import * as api from '@/api';
import type { CertInfo } from '@/api';
import { boldMarkup } from '@/utils/richText';

/** Settings → TLS certificates. */
export default function TlsTab() {
  const { t } = useTranslation();
  const { data: certs = [] } = useQuery({ queryKey: ['certs'], queryFn: api.getCerts });

  const edit = useModalState<CertInfo | null>();
  const newCa = useModalState<null>();
  const [q, setQ] = useState('');
  usePageFilter(q, setQ, t('settings.tls'));
  const words = q.trim().toLowerCase();
  const shown = words ? certs.filter((c) => [c.id, c.name, c.subject, c.issuer].some((x) => x?.toLowerCase().includes(words))) : certs;
  const selection = useSelection(shown.map((c) => c.id));
  useNavSelect(shown.map((c) => c.id), selection);
  const selected = pickSelected(shown, selection.selected, (c) => c.id);
  const bulk = useBulkAction(['certs']);
  const bulkDelete = () => bulk(selection.selected, (id) => api.deleteCert(id), {
    label: t('app.bulkDelete'),
    confirm: { title: t('app.bulkDelete'), message: t('app.bulkDeleteConfirm', { count: selection.count }), confirmText: t('app.delete'), danger: true },
  });

  const removeOne = (c: CertInfo) => bulk(new Set([c.id]), (id) => api.deleteCert(id), {
    label: t('app.delete'),
    confirm: { title: t('app.delete'), message: t('app.deleteConfirm', { name: c.name || c.id }), confirmText: t('app.delete'), danger: true },
  });

  const certColumns: Column<CertInfo>[] = [
    {
      key: 'name', title: t('tls.name'), sortValue: (cert) => cert.name || cert.id, render: (cert) => (
        <>
          <b>{cert.name || cert.id}</b>
          <span className="peer-addr-sub">{cert.id}</span>
          {isPast(cert.not_after) && <> <Badge variant="muted">{t('tls.expired')}</Badge></>}
        </>
      ),
    },
    { key: 'subject', title: t('tls.subject'), sortValue: (cert) => cert.subject || null, render: (cert) => cert.subject },
    { key: 'issuer', title: t('tls.issuer'), sortValue: (cert) => cert.issuer || null, render: (cert) => <>{cert.issuer}{cert.is_ca && <> <Badge variant="blue">CA</Badge></>}</> },
    {
      key: 'expires', title: t('tls.expires'),
      sortValue: (cert) => { const ts = Date.parse(cert.not_after); return Number.isNaN(ts) ? null : ts; },
      render: (cert) => <span className="mono">{cert.not_after}</span>,
    },
    { key: 'key', title: t('tls.hasKey'), sortValue: (cert) => cert.key_file ? 1 : 0, render: (cert) => cert.key_file ? <Badge variant="green">{t('app.yes')}</Badge> : <Badge variant="muted">{t('app.no')}</Badge> },
    actionsColumn<CertInfo>((c) => [
      { key: 'edit', icon: IconPencil, label: t('app.edit'), onClick: (el) => edit.show(c, el) },
      { key: 'delete', icon: IconTrash, label: t('app.delete'), danger: true, onClick: () => removeOne(c) },
    ]),
  ];

  usePageActions('tls', [
    { key: 'new', wide: true, icon: <IconPlus />, label: t('tls.new'), testId: 'tls-new', onClick: (e) => edit.show(null, e) },
    { key: 'ca', wide: true, icon: <IconShieldCheck />, label: t('tls.newCa'), testId: 'tls-new-ca', onClick: (e) => newCa.show(null, e) },
  ], true);
  // the search opens a certificate
  useAskedOpen((id) => { const c = certs.find((x) => x.id === id); if (c) edit.show(c); return !!c; });

  return (
    <>
      <SelectionBar count={selection.count} onClear={selection.clear}>
        <BulkButtons selected={selected} onDelete={bulkDelete} />
      </SelectionBar>
      <Card fill={1} noPadding>
        <ListScope selection={selection}>
          <Table
            id="tls"
            columns={certColumns}
            data={shown}
            rowKey={(c) => c.id}
            rowClassName={(c) => isPast(c.not_after) ? 'disabled-row' : undefined}
            emptyText={boldMarkup(t('tls.noCerts'))}
            selection={selection}
            onRowClick={(c, _i, origin) => edit.show(c, origin)}
          />
        </ListScope>
      </Card>

      <CertModal {...edit.modalProps} editing={edit.data ?? null} />
      <CaModal {...newCa.modalProps} />
    </>
  );
}
