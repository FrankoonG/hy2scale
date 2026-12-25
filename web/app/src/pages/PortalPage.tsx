import { useMemo, useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Badge, Button, Card, FormGrid, FormGroup, FormStack, Input, Select, Table, Textarea, Toggle,
  useConfirm, useToast, type Column,
} from '@hy2scale/ui';
import * as api from '@/api';
import type { PortalOrder, PortalPackage } from '@/api';

const GiB = 1024 ** 3;
type PackageDraft = {
  name: string;
  description: string;
  trafficGB: string;
  durationDays: string;
  price: string;
  currency: string;
  active: boolean;
};

const emptyDraft: PackageDraft = {
  name: '', description: '', trafficGB: '100', durationDays: '30', price: '0.00', currency: 'USD', active: true,
};

function packagePayload(draft: PackageDraft): Omit<PortalPackage, 'id'> {
  return {
    name: draft.name.trim(),
    description: draft.description.trim(),
    traffic_bytes: Number(draft.trafficGB) * GiB,
    duration_days: Number(draft.durationDays),
    price_minor: Math.round(Number(draft.price) * 100),
    currency: draft.currency.trim().toUpperCase(),
    active: draft.active,
  };
}

function formatTraffic(bytes: number) {
  return `${(bytes / GiB).toLocaleString(undefined, { maximumFractionDigits: 2 })} GB`;
}

function formatPrice(minor: number, currency: string) {
  return `${currency} ${(minor / 100).toFixed(2)}`;
}

export default function PortalPage() {
  const queryClient = useQueryClient();
  const toast = useToast();
  const confirm = useConfirm();
  const settingsQ = useQuery({ queryKey: ['settings'], queryFn: api.getUISettings });
  const certsQ = useQuery({ queryKey: ['certs'], queryFn: api.getCerts });
  const packagesQ = useQuery({ queryKey: ['portalPackages'], queryFn: api.getPortalPackages });
  const ordersQ = useQuery({ queryKey: ['portalOrders'], queryFn: api.getPortalOrders, refetchInterval: 10000 });

  const settings = settingsQ.data;
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const [listen, setListen] = useState<string | null>(null);
  const [domain, setDomain] = useState<string | null>(null);
  const [basePath, setBasePath] = useState<string | null>(null);
  const [certId, setCertId] = useState<string | null>(null);
  const [savingSettings, setSavingSettings] = useState(false);
  const [draft, setDraft] = useState<PackageDraft>(emptyDraft);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [savingPackage, setSavingPackage] = useState(false);

  const portalEnabled = enabled ?? !!settings?.portal_enabled;
  const portalListen = listen ?? settings?.portal_listen ?? '0.0.0.0:8443';
  const portalDomain = domain ?? settings?.portal_domain ?? '';
  const portalBasePath = basePath ?? settings?.portal_base_path ?? '';
  const portalCertId = certId ?? settings?.portal_cert_id ?? '';
  const queryError = settingsQ.error || certsQ.error || packagesQ.error || ordersQ.error;
  const portalURL = useMemo(() => {
    const url = new URL(window.location.origin);
    const port = portalListen.match(/:(\d+)$/)?.[1];
    if (port) url.port = port;
    if (portalDomain) url.hostname = portalDomain;
    const path = portalBasePath.trim().replace(/^\/+|\/+$/g, '');
    url.pathname = path ? `/${path}/` : '/';
    return url.toString();
  }, [portalBasePath, portalDomain, portalListen]);
  const certOptions = useMemo(() => [
    { value: '', label: 'Default certificate' },
    ...(certsQ.data || []).map((cert) => ({ value: cert.id, label: cert.name || cert.id })),
  ], [certsQ.data]);

  const saveSettings = async () => {
    setSavingSettings(true);
    try {
      await api.updateWebSettings({
        portal_enabled: portalEnabled,
        portal_listen: portalListen.trim(),
        portal_domain: portalDomain.trim(),
        portal_base_path: portalBasePath.trim(),
        portal_cert_id: portalCertId,
      });
      await queryClient.invalidateQueries({ queryKey: ['settings'] });
      toast.success('Portal settings saved.');
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setSavingSettings(false);
    }
  };

  const savePackage = async (event: FormEvent) => {
    event.preventDefault();
    const payload = packagePayload(draft);
    if (!payload.name || !Number.isInteger(payload.traffic_bytes) || payload.traffic_bytes <= 0 ||
      !Number.isInteger(payload.duration_days) || payload.duration_days <= 0 ||
      !Number.isFinite(payload.price_minor) || payload.price_minor < 0 ||
      !/^[A-Z]{3}$/.test(payload.currency)) {
      toast.error('Enter a package name, valid traffic, duration, price, and 3-letter currency code.');
      return;
    }
    setSavingPackage(true);
    try {
      if (editingId) await api.updatePortalPackage(editingId, payload);
      else await api.createPortalPackage(payload);
      await queryClient.invalidateQueries({ queryKey: ['portalPackages'] });
      setDraft(emptyDraft);
      setEditingId(null);
      toast.success(editingId ? 'Package updated.' : 'Package created.');
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setSavingPackage(false);
    }
  };

  const editPackage = (pkg: PortalPackage) => {
    setEditingId(pkg.id);
    setDraft({
      name: pkg.name,
      description: pkg.description || '',
      trafficGB: String(pkg.traffic_bytes / GiB),
      durationDays: String(pkg.duration_days),
      price: (pkg.price_minor / 100).toFixed(2),
      currency: pkg.currency,
      active: pkg.active,
    });
  };

  const removePackage = async (pkg: PortalPackage) => {
    if (!await confirm({
      title: 'Delete package',
      message: `Delete "${pkg.name}"? Existing orders will remain in the order history.`,
      confirmText: 'Delete',
      danger: true,
    })) return;
    try {
      await api.deletePortalPackage(pkg.id);
      await queryClient.invalidateQueries({ queryKey: ['portalPackages'] });
      if (editingId === pkg.id) {
        setEditingId(null);
        setDraft(emptyDraft);
      }
      toast.success('Package deleted.');
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    }
  };

  const reviewOrder = async (order: PortalOrder, status: 'approved' | 'rejected') => {
    const approve = status === 'approved';
    const message = approve
      ? `Approve ${order.package_name} for ${order.username}? This increases the data allowance for limited accounts and extends the user's expiry date. Confirm payment before approving.`
      : `Reject the ${order.package_name} order from ${order.username}?`;
    if (!await confirm({ title: approve ? 'Approve order' : 'Reject order', message, confirmText: approve ? 'Approve and apply' : 'Reject', danger: !approve })) return;
    try {
      await api.reviewPortalOrder(order.id, status);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['portalOrders'] }),
        queryClient.invalidateQueries({ queryKey: ['users'] }),
      ]);
      toast.success(approve ? 'Order approved and package applied.' : 'Order rejected.');
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    }
  };

  const packageColumns: Column<PortalPackage>[] = [
    { key: 'name', title: 'Package', render: (pkg) => <><strong>{pkg.name}</strong>{pkg.description && <div className="cell-small text-muted">{pkg.description}</div>}</> },
    { key: 'traffic', title: 'Traffic', render: (pkg) => formatTraffic(pkg.traffic_bytes) },
    { key: 'duration', title: 'Duration', render: (pkg) => `${pkg.duration_days} days` },
    { key: 'price', title: 'Price', render: (pkg) => formatPrice(pkg.price_minor, pkg.currency) },
    { key: 'status', title: 'Status', render: (pkg) => <Badge variant={pkg.active ? 'green' : 'muted'}>{pkg.active ? 'Active' : 'Hidden'}</Badge> },
    { key: 'actions', title: 'Actions', render: (pkg) => <><Button size="sm" onClick={() => editPackage(pkg)}>Edit</Button>{' '}<Button size="sm" variant="danger" onClick={() => removePackage(pkg)}>Delete</Button></> },
  ];

  const orderColumns: Column<PortalOrder>[] = [
    { key: 'username', title: 'User', render: (order) => order.username },
    { key: 'package', title: 'Package', render: (order) => order.package_name },
    { key: 'details', title: 'Package details', render: (order) => `${formatTraffic(order.traffic_bytes)} · ${order.duration_days} days · ${formatPrice(order.price_minor, order.currency)}` },
    { key: 'created', title: 'Requested', render: (order) => new Date(order.created_at).toLocaleString() },
    { key: 'status', title: 'Status', render: (order) => <Badge variant={order.status === 'approved' ? 'green' : order.status === 'rejected' ? 'red' : 'orange'}>{order.status}</Badge> },
    { key: 'actions', title: 'Actions', render: (order) => order.status === 'pending' ? <><Button size="sm" variant="success" onClick={() => reviewOrder(order, 'approved')}>Approve</Button>{' '}<Button size="sm" variant="danger" onClick={() => reviewOrder(order, 'rejected')}>Reject</Button></> : '—' },
  ];

  return (
    <div className="hy-page">
      {queryError && (
        <div className="portal-error" role="alert">
          Could not load portal data: {queryError instanceof Error ? queryError.message : String(queryError)}
        </div>
      )}
      <Card title="User Portal">
        <FormStack maxWidth={680}>
          <p className="text-muted">Configure the customer portal listener and manage the service packages customers can order.</p>
          <FormGroup label="Enable customer portal" hint="Users sign in with the username and password configured for their existing service account.">
            <Toggle checked={portalEnabled} onChange={(event) => setEnabled(event.target.checked)} data-testid="portal-enabled" />
          </FormGroup>
          <FormGrid>
            <FormGroup label="Listen address" hint="Keep this listener separate from the admin panel, for example 0.0.0.0:8443.">
              <Input className="mono" value={portalListen} onChange={(event) => setListen(event.target.value)} placeholder="0.0.0.0:8443" />
            </FormGroup>
            <FormGroup label="Domain (optional)" hint="Requests are restricted to this Host when set.">
              <Input value={portalDomain} onChange={(event) => setDomain(event.target.value)} placeholder="users.example.com" />
            </FormGroup>
          </FormGrid>
          <FormGrid>
            <FormGroup label="Base path" hint="Leave empty or use / for the root; otherwise use a path such as /portal.">
              <Input className="mono" value={portalBasePath} onChange={(event) => setBasePath(event.target.value)} placeholder="/portal" />
            </FormGroup>
            <FormGroup label="TLS certificate">
              <Select value={portalCertId} onChange={(event) => setCertId(event.target.value)} options={certOptions} />
            </FormGroup>
          </FormGrid>
          <p className="text-muted">Portal URL: <a href={portalURL} target="_blank" rel="noreferrer">{portalURL}</a></p>
          <Button variant="primary" onClick={saveSettings} loading={savingSettings}>Save portal settings</Button>
        </FormStack>
      </Card>

      <Card title="Orderable packages" count={packagesQ.data?.length || 0} noPadding>
        <Table id="portal-packages" columns={packageColumns} data={packagesQ.data || []} rowKey={(pkg) => pkg.id} emptyText="No packages have been created." />
      </Card>

      <Card title={editingId ? 'Edit package' : 'Create package'}>
        <form onSubmit={savePackage}>
          <FormStack maxWidth={760}>
            <FormGrid>
              <FormGroup label="Package name" required>
                <Input required maxLength={100} value={draft.name} onChange={(event) => setDraft({ ...draft, name: event.target.value })} />
              </FormGroup>
              <FormGroup label="Description">
                <Textarea rows={2} maxLength={500} value={draft.description} onChange={(event) => setDraft({ ...draft, description: event.target.value })} />
              </FormGroup>
            </FormGrid>
            <FormGrid>
              <FormGroup label="Traffic allowance (GB)" required>
                <Input type="number" min="1" max="10000" step="1" required value={draft.trafficGB} onChange={(event) => setDraft({ ...draft, trafficGB: event.target.value })} />
              </FormGroup>
              <FormGroup label="Validity (days)" required>
                <Input type="number" min="1" max="3650" step="1" required value={draft.durationDays} onChange={(event) => setDraft({ ...draft, durationDays: event.target.value })} />
              </FormGroup>
              <FormGroup label="Price" required hint="Enter a decimal amount; stored to two decimal places.">
                <Input type="number" min="0" step="0.01" required value={draft.price} onChange={(event) => setDraft({ ...draft, price: event.target.value })} />
              </FormGroup>
              <FormGroup label="Currency" required hint="Three-letter currency code, for example USD.">
                <Input required minLength={3} maxLength={3} value={draft.currency} onChange={(event) => setDraft({ ...draft, currency: event.target.value.toUpperCase() })} />
              </FormGroup>
            </FormGrid>
            <FormGroup label="Visible in customer portal">
              <Toggle checked={draft.active} onChange={(event) => setDraft({ ...draft, active: event.target.checked })} />
            </FormGroup>
            <div>
              <Button type="submit" variant="primary" loading={savingPackage}>{editingId ? 'Save package' : 'Create package'}</Button>{' '}
              {editingId && <Button type="button" onClick={() => { setEditingId(null); setDraft(emptyDraft); }}>Cancel</Button>}
            </div>
          </FormStack>
        </form>
      </Card>

      <Card title="Customer orders" count={ordersQ.data?.length || 0} noPadding>
        <Table id="portal-orders" columns={orderColumns} data={ordersQ.data || []} rowKey={(order) => order.id} emptyText="No customer orders yet." />
      </Card>
    </div>
  );
}
