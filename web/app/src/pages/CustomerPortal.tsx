import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { Button, Input } from '@hy2scale/ui';
import { getBasePath } from '@/api/client';

type PortalMe = {
  username: string;
  enabled: boolean;
  status: string;
  expiry_date: string;
  traffic_used: number;
  traffic_limit: number;
  traffic_remaining: number;
  traffic_reset: string;
  next_reset: string;
  rate_up: number;
  rate_down: number;
  max_devices: number;
  active_devices: number;
};
type PortalPackage = {
  id: string;
  name: string;
  description?: string;
  traffic_bytes: number;
  traffic_unlimited?: boolean;
  duration_days: number;
  duration_unlimited?: boolean;
  bandwidth_mode?: string;
  rate_up?: number;
  rate_down?: number;
  price_minor: number;
  currency: string;
};
type PortalOrder = {
  id: string;
  package_name: string;
  traffic_bytes: number;
  traffic_unlimited?: boolean;
  duration_days: number;
  duration_unlimited?: boolean;
  bandwidth_mode?: string;
  rate_up?: number;
  rate_down?: number;
  price_minor: number;
  currency: string;
  status: string;
  created_at: string;
};
type PortalDevice = {
  key: string;
  source_ip: string;
  tunnel_ips?: string[];
  protocols: string[];
  connect_at: number;
};
type PortalConnection = {
  label?: string;
  server?: string;
  port?: number;
  port_range?: string;
  transport?: string;
  method?: string;
  tls?: boolean;
  sni?: string;
  username?: string;
  password?: string;
  auth_mode?: string;
  server_id?: string;
  remote_id?: string;
  psk?: string;
  profile_path?: string;
};
type PortalGuide = {
  protocol: string;
  title: string;
  description?: string;
  instructions?: string;
  connections?: PortalConnection[];
};
type PortalAnnouncement = {
  id: string;
  title: string;
  message: string;
  created_at: string;
};
type PortalPublicConfig = {
  brand_title: string;
  login_title: string;
  message: string;
  logo_url: string;
};
type Dashboard = {
  me: PortalMe;
  devices: PortalDevice[];
  portalBrowser: string;
  guides: PortalGuide[];
  announcements: PortalAnnouncement[];
  packages: PortalPackage[];
  orders: PortalOrder[];
};

const GiB = 1024 ** 3;
const basePath = getBasePath();

async function portalRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body) headers.set('Content-Type', 'application/json');
  if (init.method && init.method !== 'GET') headers.set('X-Requested-With', 'hy2scale-portal');
  const response = await fetch(`${basePath}${path}`, {
    ...init,
    headers,
    credentials: 'same-origin',
  });
  if (!response.ok) {
    const message = (await response.text()).trim();
    throw new Error(message || `Request failed (${response.status})`);
  }
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}

function formatBytes(bytes: number) {
  return `${(bytes / GiB).toLocaleString(undefined, { maximumFractionDigits: 2 })} GB`;
}

function formatPrice(minor: number, currency: string) {
  return `${currency} ${(minor / 100).toFixed(2)}`;
}

function formatRate(bytesPerSecond?: number) {
  if (!bytesPerSecond) return 'Unlimited';
  const mbps = bytesPerSecond / 125_000;
  return `${mbps.toLocaleString(undefined, { maximumFractionDigits: 2 })} Mbps`;
}

function formatDate(value: string) {
  if (!value) return 'No expiry date';
  const date = new Date(`${value}T00:00:00`);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleDateString();
}

async function fetchDashboard(): Promise<Dashboard> {
  const [me, devicesResult, servicesResult, announcementsResult, packages, ordersResult] = await Promise.all([
    portalRequest<PortalMe>('/api/me'),
    portalRequest<{ devices: PortalDevice[]; portal_browser: string }>('/api/devices'),
    portalRequest<{ guides: PortalGuide[] }>('/api/services'),
    portalRequest<{ announcements: PortalAnnouncement[] }>('/api/announcements'),
    portalRequest<PortalPackage[]>('/api/packages'),
    portalRequest<{ orders: PortalOrder[] }>('/api/orders'),
  ]);
  return {
    me,
    devices: devicesResult.devices,
    portalBrowser: devicesResult.portal_browser,
    guides: servicesResult.guides,
    announcements: announcementsResult.announcements,
    packages,
    orders: ordersResult.orders,
  };
}

export default function CustomerPortal() {
  const [dashboard, setDashboard] = useState<Dashboard | null>(null);
  const [publicConfig, setPublicConfig] = useState<PortalPublicConfig>({
    brand_title: 'Customer Portal',
    login_title: 'Customer Portal',
    message: 'Sign in with the username and password provided for your service account.',
    logo_url: '/portal-brand-icon',
  });
  const [checkingSession, setCheckingSession] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [selectedPackage, setSelectedPackage] = useState('');
  const [notificationsOpen, setNotificationsOpen] = useState(false);

  const loadDashboard = useCallback(async () => {
    setError('');
    try {
      setDashboard(await fetchDashboard());
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : String(requestError));
      throw requestError;
    }
  }, []);

  const retrySession = async () => {
    setCheckingSession(true);
    setError('');
    try {
      setDashboard(await fetchDashboard());
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : String(requestError));
    } finally {
      setCheckingSession(false);
    }
  };

  useEffect(() => {
    let active = true;
    portalRequest<PortalPublicConfig>('/api/portal-config').then((config) => {
      if (active) {
        setPublicConfig(config);
        document.title = config.brand_title;
        const iconURL = `${basePath}${config.logo_url}`;
        for (const rel of ['icon', 'apple-touch-icon']) {
          let link = document.head.querySelector<HTMLLinkElement>(`link[rel="${rel}"]`);
          if (!link) {
            link = document.createElement('link');
            link.rel = rel;
            document.head.appendChild(link);
          }
          link.href = iconURL;
        }
      }
    }).catch((requestError: unknown) => {
      if (active) setError(requestError instanceof Error ? requestError.message : String(requestError));
    });
    fetchDashboard().then((data) => {
      if (active) setDashboard(data);
    }).catch((requestError: unknown) => {
      if (active && requestError instanceof Error && !requestError.message.includes('unauthorized')) {
        setError(requestError.message);
      }
    }).finally(() => {
      if (active) setCheckingSession(false);
    });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (!dashboard) return;
    let active = true;
    const timer = window.setInterval(() => {
      fetchDashboard().then((data) => {
        if (active) {
          setDashboard(data);
          setError('');
        }
      }).catch((requestError: unknown) => {
        if (!active) return;
        const message = requestError instanceof Error ? requestError.message : String(requestError);
        if (message.includes('unauthorized')) setDashboard(null);
        else setError(message);
      });
    }, 15000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [dashboard?.me.username]);

  const signIn = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      await portalRequest('/api/login', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      });
      setPassword('');
      await loadDashboard();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : String(requestError));
    } finally {
      setBusy(false);
    }
  };

  const signOut = async () => {
    setBusy(true);
    try {
      await portalRequest('/api/logout', { method: 'POST' });
      setDashboard(null);
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : String(requestError));
    } finally {
      setBusy(false);
    }
  };

  const downloadOpenVPNProfile = async (path: string) => {
    setBusy(true);
    setError('');
    try {
      const response = await fetch(`${basePath}${path}`, { credentials: 'same-origin' });
      if (!response.ok) {
        const message = (await response.text()).trim();
        throw new Error(message || `Request failed (${response.status})`);
      }
      const objectURL = URL.createObjectURL(await response.blob());
      const anchor = document.createElement('a');
      anchor.href = objectURL;
      anchor.download = 'service.ovpn';
      anchor.click();
      URL.revokeObjectURL(objectURL);
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : String(requestError));
    } finally {
      setBusy(false);
    }
  };

  const orderPackage = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedPackage) return;
    setBusy(true);
    setError('');
    try {
      await portalRequest('/api/orders', {
        method: 'POST',
        body: JSON.stringify({ package_id: selectedPackage }),
      });
      await loadDashboard();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : String(requestError));
    } finally {
      setBusy(false);
    }
  };

  const usagePercent = useMemo(() => {
    if (!dashboard?.me.traffic_limit) return 0;
    return Math.min(100, Math.max(0, dashboard.me.traffic_used / dashboard.me.traffic_limit * 100));
  }, [dashboard?.me.traffic_limit, dashboard?.me.traffic_used]);

  if (checkingSession) return <main className="portal-shell"><section className="portal-card">Loading your account…</section></main>;
  if (!dashboard) {
    return (
      <main className="portal-shell">
        <form className="portal-card portal-login" onSubmit={signIn}>
          <div className="portal-branding">
            <img src={`${basePath}${publicConfig.logo_url}`} alt="" />
            <span>{publicConfig.brand_title}</span>
          </div>
          <h1>{publicConfig.login_title}</h1>
          <p>{publicConfig.message}</p>
          {error && <div className="portal-error" role="alert">{error}</div>}
          <label htmlFor="portal-username">Username</label>
          <Input id="portal-username" autoComplete="username" required value={username} onChange={(event) => setUsername(event.target.value)} />
          <label htmlFor="portal-password">Password</label>
          <Input id="portal-password" type="password" autoComplete="current-password" required value={password} onChange={(event) => setPassword(event.target.value)} />
          <Button type="submit" variant="primary" fullWidth loading={busy}>Sign in</Button>
          {error && <Button type="button" className="portal-retry" onClick={retrySession}>Retry connection</Button>}
        </form>
        <footer className="portal-footer">© {new Date().getFullYear()} {publicConfig.brand_title}</footer>
      </main>
    );
  }

  const me = dashboard.me;
  return (
    <main className="portal-shell">
      <header className="portal-topbar">
        <div className="portal-branding">
          <img src={`${basePath}${publicConfig.logo_url}`} alt="" />
          <h1>{publicConfig.brand_title}</h1>
        </div>
        <div className="portal-account">
          <span>{me.username}</span>
          <Button className="portal-bell" aria-label={`Notifications (${dashboard.announcements.length})`} onClick={() => setNotificationsOpen(true)}>
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4" /></svg>
            {dashboard.announcements.length > 0 && <span className="portal-bell-count">{dashboard.announcements.length}</span>}
          </Button>
          <Button variant="danger" onClick={signOut} disabled={busy}>Sign out</Button>
        </div>
      </header>
      {error && <div className="portal-error" role="alert">{error}</div>}
      {notificationsOpen && (
        <div className="portal-modal-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) setNotificationsOpen(false); }}>
          <section className="portal-modal" role="dialog" aria-modal="true" aria-labelledby="portal-notifications-title">
            <div className="portal-section-heading">
              <h2 id="portal-notifications-title">Notifications</h2>
              <Button aria-label="Close notifications" onClick={() => setNotificationsOpen(false)}>Close</Button>
            </div>
            {dashboard.announcements.length ? dashboard.announcements.map((announcement) => (
              <article className="portal-announcement" key={announcement.id}>
                <strong>{announcement.title}</strong><p>{announcement.message}</p>
                <time>{new Date(announcement.created_at).toLocaleDateString()}</time>
              </article>
            )) : <p className="portal-muted">There are no notifications.</p>}
          </section>
        </div>
      )}
      <section className="portal-grid">
        <article className="portal-card">
          <h2>Service status</h2>
          <p className={`portal-status ${me.status}`}>{me.status.replace('_', ' ')}</p>
          <dl><dt>Expires</dt><dd>{formatDate(me.expiry_date)}</dd><dt>Active devices</dt><dd>{me.active_devices}{me.max_devices ? ` / ${me.max_devices}` : ''}</dd></dl>
        </article>
        <article className="portal-card">
          <h2>Data usage</h2>
          <div className="portal-usage">{formatBytes(me.traffic_used)} used</div>
          <div className="portal-progress"><span style={{ width: `${usagePercent}%` }} /></div>
          <p>{me.traffic_limit > 0 ? `${formatBytes(me.traffic_remaining)} remaining of ${formatBytes(me.traffic_limit)}` : 'Unlimited data'}</p>
          {me.next_reset && <p className="portal-muted">Resets {new Date(me.next_reset).toLocaleString()}</p>}
        </article>
      </section>

      <section className="portal-card">
        <h2>Enabled services</h2>
        {dashboard.guides.length ? <div className="portal-list">{dashboard.guides.map((guide) => (
            <article className="portal-service-guide" key={guide.protocol}>
              <h3>{guide.title}</h3>
              {guide.description && <p>{guide.description}</p>}
              {guide.instructions && <p className="portal-guide-instructions">{guide.instructions}</p>}
              {(guide.connections || []).map((connection, index) => (
                <div className="portal-connection" key={`${guide.protocol}-${index}`}>
                  {connection.label && <strong>{connection.label}</strong>}
                  <dl>
                    {connection.server && <><dt>Server address</dt><dd>{connection.server}</dd></>}
                    {connection.port && <><dt>Port</dt><dd>{connection.port}</dd></>}
                    {connection.port_range && <><dt>Ports</dt><dd>{connection.port_range}</dd></>}
                    {connection.transport && <><dt>Protocol / transport</dt><dd>{connection.transport}</dd></>}
                    {connection.method && <><dt>Encryption</dt><dd>{connection.method}</dd></>}
                    {connection.tls && <><dt>TLS</dt><dd>Enabled</dd></>}
                    {connection.sni && <><dt>Server name (SNI)</dt><dd>{connection.sni}</dd></>}
                    {connection.auth_mode && <><dt>Authentication</dt><dd>{connection.auth_mode}</dd></>}
                    {connection.server_id && <><dt>Server identity</dt><dd>{connection.server_id}</dd></>}
                    {connection.remote_id && <><dt>Remote identity</dt><dd>{connection.remote_id}</dd></>}
                    {connection.username && <><dt>Username</dt><dd><code>{connection.username}</code></dd></>}
                    {connection.password && <><dt>Password</dt><dd><code>{connection.password}</code></dd></>}
                    {connection.psk && <><dt>Pre-shared key</dt><dd><code>{connection.psk}</code></dd></>}
                  </dl>
                  {connection.profile_path && (
                    <Button size="sm" onClick={() => downloadOpenVPNProfile(connection.profile_path!)} disabled={busy}>
                      Download OpenVPN profile
                    </Button>
                  )}
                </div>
              ))}
            </article>
          ))}</div> : <p className="portal-muted">No enabled services are available for your account.</p>}
      </section>

      <section className="portal-card">
        <h2>Active devices</h2>
        <p className="portal-muted">Portal browser (estimated): {dashboard.portalBrowser}. The VPN server cannot verify that this is the same physical device as a VPN connection.</p>
        {dashboard.devices.length ? <div className="portal-list">{dashboard.devices.map((device) => (
          <div className="portal-list-row" key={device.key}>
            <div><strong>VPN device</strong><span className="portal-muted">Source IP: {device.source_ip}</span>
              {!!device.tunnel_ips?.length && <span className="portal-muted">Tunnel IP: {device.tunnel_ips.join(', ')}</span>}
            </div>
            <span>{device.protocols.join(', ') || 'Active service'}</span>
          </div>
        ))}</div> : <p className="portal-muted">No active devices.</p>}
      </section>

      <section className="portal-card">
        <h2>Available packages</h2>
        {dashboard.packages.length ? (
          <form onSubmit={orderPackage}>
            <div className="portal-package-grid">{dashboard.packages.map((pkg) => (
              <label className={`portal-package ${selectedPackage === pkg.id ? 'selected' : ''}`} key={pkg.id}>
                <input type="radio" name="package" value={pkg.id} checked={selectedPackage === pkg.id} onChange={() => setSelectedPackage(pkg.id)} />
                <strong>{pkg.name}</strong>
                <span>{pkg.traffic_unlimited ? 'Unlimited data' : formatBytes(pkg.traffic_bytes)} · {pkg.duration_unlimited ? 'Unlimited validity' : `${pkg.duration_days} days`}</span>
                <small>{pkg.bandwidth_mode === 'limited'
                  ? `Speed cap: ↑ ${formatRate(pkg.rate_up)} / ↓ ${formatRate(pkg.rate_down)}`
                  : pkg.bandwidth_mode === 'unlimited' ? 'Unlimited bandwidth' : 'Keeps your current speed limits'}</small>
                <b>{formatPrice(pkg.price_minor, pkg.currency)}</b>
                {pkg.description && <small>{pkg.description}</small>}
              </label>
            ))}</div>
            <p className="portal-muted">Orders are requests. The administrator will verify payment and approve your package.</p>
            <Button type="submit" variant="primary" disabled={!selectedPackage || busy} loading={busy}>Request package</Button>
          </form>
        ) : <p className="portal-muted">There are no packages available right now.</p>}
      </section>

      <section className="portal-card">
        <h2>My orders</h2>
        {dashboard.orders.length ? <div className="portal-list">{dashboard.orders.map((order) => (
          <div className="portal-list-row" key={order.id}>
            <div><strong>{order.package_name}</strong><span className="portal-muted">{new Date(order.created_at).toLocaleString()}</span></div>
            <span>{order.traffic_unlimited ? 'Unlimited data' : formatBytes(order.traffic_bytes)} · {order.duration_unlimited ? 'Unlimited validity' : `${order.duration_days} days`} · {order.bandwidth_mode === 'limited' ? `↑ ${formatRate(order.rate_up)} / ↓ ${formatRate(order.rate_down)}` : order.bandwidth_mode === 'unlimited' ? 'Unlimited bandwidth' : 'Keeps current speed limits'} · {formatPrice(order.price_minor, order.currency)}</span>
            <b className={`portal-order-status ${order.status}`}>{order.status}</b>
          </div>
        ))}</div> : <p className="portal-muted">You have not placed any orders.</p>}
      </section>
      <footer className="portal-footer">© {new Date().getFullYear()} {publicConfig.brand_title}</footer>
    </main>
  );
}
