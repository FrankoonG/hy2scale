import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  Autocomplete, Badge, Button, Card, DetailGrid, IconActivity, IconDownload, IconRotateCw, IconX, Input, Modal, Select, Table,
  useModalState, useStoredState, boolCodec, type Column, type DetailItem,
} from '@hy2scale/ui';
import { getUsers } from '@/api';
import {
  getAudit, getAuditStats, auditExportUrl, type AuditFilter, type AuditRecord, type AuditStats,
} from '@/api/storage';
import { GeoDetails, IPFlag } from '@/components/CountryFlag';
import { useGeo, hostOf, isIPLiteral } from '@/hooks/useGeo';
import { fmtBytes } from '@/hooks/useFormat';
import { useStorageDialog } from '@/components/StorageCard';
import { usePageFilter } from '@/store/searchScope';
import { usePageActions } from '@/store/barActions';
import { AreaList, type AreaGroup } from '@/shell/area';

/*
 * Audit: the flows this node handled, newest first. The directory holds the
 * filters, which run on the node; pages are fetched with its cursor ("Load
 * more").
 */

type Range = '1h' | '24h' | '7d' | '30d' | 'all';
const RANGE_MS: Record<Range, number> = { '1h': 3600e3, '24h': 86400e3, '7d': 7 * 86400e3, '30d': 30 * 86400e3, all: 0 };
const PAGE = 200;
const REFRESH_MS = 10_000;
const INBOUNDS = ['local', 'forward', 'socks5', 'http', 'ss', 'trojan', 'hy2', 'ikev2', 'l2tp', 'openvpn', 'wireguard', 'access', 'relay', 'remote'];

/** Display names of application protocols (technical identifiers). */
const APP_NAMES: Record<string, string> = {
  tls: 'TLS', http: 'HTTP', http2: 'HTTP/2', quic: 'QUIC', dns: 'DNS', mdns: 'mDNS', ssh: 'SSH', rdp: 'RDP', vnc: 'VNC',
  smb: 'SMB', smtp: 'SMTP', ftp: 'FTP', pop3: 'POP3', imap: 'IMAP', mysql: 'MySQL', postgres: 'PostgreSQL', redis: 'Redis',
  mqtt: 'MQTT', xmpp: 'XMPP', socks5: 'SOCKS5', bittorrent: 'BitTorrent', stun: 'STUN', ntp: 'NTP', dtls: 'DTLS',
  wireguard: 'WireGuard', openvpn: 'OpenVPN', ike: 'IKE', ssdp: 'SSDP', sip: 'SIP', tcp: 'TCP', udp: 'UDP',
};
const APP_FILTER = ['tls', 'http', 'quic', 'dns', 'ssh', 'stun', 'wireguard', 'bittorrent', 'rdp', 'smtp', 'ntp', '-'];
const appName = (k: string) => APP_NAMES[k] ?? k.toUpperCase();

/** The ticked lists of the filters: an unticked value is left out. */
type Group = 'inbound' | 'exit' | 'proto' | 'app' | 'result';
const GROUPS: Group[] = ['result', 'exit', 'proto', 'app', 'inbound'];
/** The long lists start folded. */
const SHUT: Group[] = ['app', 'inbound'];
const GROUP_VALUES: Record<Group, string[]> = {
  inbound: INBOUNDS,
  exit: ['direct', 'node', 'blocked'],
  proto: ['tcp', 'udp', 'icmp'],
  app: APP_FILTER,
  result: ['ok', 'error', 'refused', 'blocked'],
};
type Hidden = Record<Group, string[]>;
const NONE_HIDDEN: Hidden = { inbound: [], exit: [], proto: [], app: [], result: [] };

const pad = (n: number) => String(n).padStart(2, '0');
function fmtTime(ms: number): string {
  const d = new Date(ms);
  const time = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return d.toDateString() === new Date().toDateString() ? time : `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${time}`;
}
function fmtDur(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(s < 10 ? 1 : 0)} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${Math.round(s % 60)}s`;
  return `${Math.floor(m / 60)}h ${m % 60}m`;
}

/** Debounced copy of a value. */
function useDebounced<T>(v: T, ms: number): T {
  const [d, setD] = useState(v);
  useEffect(() => { const id = setTimeout(() => setD(v), ms); return () => clearTimeout(id); }, [v, ms]);
  return d;
}

/** Where the page was opened from (a user's active device). */
export interface AuditFrom { user?: string; src?: string; inbound?: string }

export default function AuditPage() {
  const { t } = useTranslation();
  const [range, setRange] = useStoredState<Range>('hy-audit-range', '24h');
  const [auto, setAuto] = useStoredState('hy-audit-auto', false, boolCodec);
  const [q, setQ] = useState('');
  usePageFilter(q, setQ);
  // opened from a user's active device: that user, address and inbound (taken once)
  const location = useLocation();
  const navigate = useNavigate();
  const [from] = useState(() => (location.state as AuditFrom | null) || {});
  const [src, setSrc] = useState<string>(from.src || '');
  const [user, setUser] = useState<string>(from.user || '');
  useEffect(() => {
    if (location.state) navigate(location.pathname, { replace: true, state: null });
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const [dst, setDst] = useState('');
  const [hidden, setHidden] = useState<Hidden>(() => (from.inbound && INBOUNDS.includes(from.inbound)
    ? { ...NONE_HIDDEN, inbound: INBOUNDS.filter((v) => v !== from.inbound) } : NONE_HIDDEN));
  // one debounce per field: an object made each render never settles and
  // reloaded the page in a loop
  const dq = useDebounced(q, 400);
  const dsrc = useDebounced(src, 400);
  const ddst = useDebounced(dst, 400);

  const [records, setRecords] = useState<AuditRecord[]>([]);
  const [cursor, setCursor] = useState<string | undefined>();
  const [truncated, setTruncated] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [stats, setStats] = useState<AuditStats | null>(null);
  const [statsLoading, setStatsLoading] = useState(false);
  // a newer request cancels the one before (the node stops that scan too)
  const listCtl = useRef<AbortController | null>(null);
  const statsCtl = useRef<AbortController | null>(null);
  useEffect(() => () => { listCtl.current?.abort(); statsCtl.current?.abort(); }, []);

  const filter = useMemo<AuditFilter>(() => ({
    from: RANGE_MS[range] ? Date.now() - RANGE_MS[range] : undefined,
    q: dq.trim(), src: dsrc.trim(), dst: ddst.trim(), user: user || undefined,
    not_inbound: hidden.inbound.join(','), not_exit: hidden.exit.join(','), not_proto: hidden.proto.join(','),
    not_app: hidden.app.join(','), not_result: hidden.result.join(','),
  }), [range, dq, dsrc, ddst, hidden, user]);

  const load = useCallback(async (more: boolean) => {
    listCtl.current?.abort();
    const c = new AbortController();
    listCtl.current = c;
    setLoading(true);
    setError('');
    try {
      const f = more ? filter : { ...filter, from: RANGE_MS[range] ? Date.now() - RANGE_MS[range] : undefined };
      const page = await getAudit(f, PAGE, more ? cursor : undefined, c.signal);
      if (c.signal.aborted) return;
      setRecords((prev) => (more ? prev.concat(page.records) : page.records));
      setCursor(page.next_cursor || undefined);
      setTruncated(!!page.truncated);
    } catch (e: any) {
      if (!c.signal.aborted) setError(String(e?.message || e));
    } finally {
      if (listCtl.current === c) setLoading(false);
    }
  }, [filter, cursor, range]);

  // the summary (whole range, no filters) loads on its own
  const loadStats = useCallback(async () => {
    statsCtl.current?.abort();
    const c = new AbortController();
    statsCtl.current = c;
    setStatsLoading(true);
    try {
      const st = await getAuditStats({ from: RANGE_MS[range] ? Date.now() - RANGE_MS[range] : undefined }, c.signal);
      if (!c.signal.aborted) setStats(st);
    } catch {
      if (!c.signal.aborted) setStats(null);
    } finally {
      if (statsCtl.current === c) setStatsLoading(false);
    }
  }, [range]);

  const refresh = useCallback(() => { load(false); loadStats(); }, [load, loadStats]);
  useEffect(() => { load(false); }, [filter]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { loadStats(); }, [loadStats]);
  useEffect(() => {
    if (!auto) return;
    const id = setInterval(refresh, REFRESH_MS);
    return () => clearInterval(id);
  }, [auto, refresh]);

  const detail = useModalState<AuditRecord>();

  const columns: Column<AuditRecord>[] = [
    { key: 'time', title: t('audit.time'), render: (r) => <TimeCell r={r} />, sortValue: (r) => r.start, hideable: false },
    { key: 'dur', title: t('audit.duration'), render: (r) => <span className="nowrap">{fmtDur(Math.max(0, r.end - r.start))}{r.partial ? ' …' : ''}</span>, sortValue: (r) => r.end - r.start, defaultHidden: true },
    { key: 'proto', title: t('audit.proto'), render: (r) => <ProtoCell r={r} />, sortValue: (r) => r.app || r.proto },
    { key: 'inbound', title: t('audit.inbound'), render: (r) => <Badge variant="muted">{t(`audit.in.${r.inbound}`, { defaultValue: r.inbound })}</Badge> },
    { key: 'src', title: t('audit.source'), render: (r) => <Source r={r} />, sortValue: (r) => r.user || r.src || '' },
    { key: 'dst', title: t('audit.destination'), render: (r) => <Dest r={r} />, sortValue: (r) => r.dst_host || r.dst || '' },
    { key: 'policy', title: t('audit.policy'), render: (r) => <PolicyCell r={r} />, sortValue: (r) => r.rule || '' },
    { key: 'link', title: t('audit.link'), render: (r) => <Link r={r} />, defaultHidden: true },
    { key: 'exit', title: t('audit.exit'), render: (r) => <ExitCell r={r} /> },
    { key: 'egress', title: t('audit.egress'), render: (r) => <Egress r={r} />, defaultHidden: true },
    { key: 'up', title: '↑', menuTitle: t('audit.up'), render: (r) => <span className="nowrap num">{fmtBytes(r.up || 0)}</span>, sortValue: (r) => r.up || 0, className: 'num' },
    { key: 'down', title: '↓', menuTitle: t('audit.down'), render: (r) => <span className="nowrap num">{fmtBytes(r.down || 0)}</span>, sortValue: (r) => r.down || 0, className: 'num' },
    { key: 'result', title: t('audit.result'), render: (r) => <ResultBadge r={r} /> },
  ];

  // source suggestions: the users, and the biggest sources of the range
  const { data: users } = useQuery({ queryKey: ['users'], queryFn: getUsers, staleTime: 60_000 });
  const srcOptions = useMemo(() => Array.from(new Set([
    ...(users || []).map((u) => u.username),
    ...(stats?.top_users || []).map((x) => x.key),
    ...(stats?.top_sources || []).map((x) => x.key),
  ].filter(Boolean))), [users, stats]);
  const groupLabel = (g: Group, v: string) => {
    switch (g) {
      case 'inbound': return t(`audit.in.${v}`);
      case 'exit': return t(`audit.exitKind.${v}`);
      case 'proto': return v.toUpperCase();
      case 'app': return v === '-' ? t('audit.appUnknown') : appName(v);
      default: return t(`audit.res.${v}`);
    }
  };

  const filtered = !!(src || dst || user) || GROUPS.some((g) => hidden[g].length > 0);
  const clear = () => { setSrc(''); setDst(''); setUser(''); setHidden(NONE_HIDDEN); };
  const directory: AreaGroup[] = [
    { key: 'range', items: (['1h', '24h', '7d', '30d', 'all'] as Range[]).map((k) => ({
      key: `range:${k}`, label: t(k === 'all' ? 'audit.anyTime' : `audit.range.${k}`), active: range === k, keep: true, testId: `audit-range-${k}`, onClick: () => setRange(k),
    })) },
    { key: 'who', label: t('audit.addresses'), items: [], body: (
      <div className="area-fields">
        <div data-testid="audit-user">
          <Select value={user} onChange={(e) => setUser(e.target.value)}
            options={[{ value: '', label: t('audit.allUsers') },
              ...[...new Set([...(users || []).map((u) => u.username), ...(user ? [user] : [])])].sort().map((n) => ({ value: n, label: n }))]} />
        </div>
        <Autocomplete options={srcOptions} value={src} onChange={setSrc} placeholder={t('audit.source')} testId="audit-src" className="audit-src" />
        <Input value={dst} onChange={(e) => setDst(e.target.value)} placeholder={t('audit.destination')} data-testid="audit-dst" />
      </div>
    ) },
    ...GROUPS.map((g): AreaGroup => {
      const off = hidden[g];
      const set = (values: string[]) => setHidden({ ...hidden, [g]: values });
      const values = GROUP_VALUES[g];
      return {
        key: g, label: t(`audit.group.${g}`), fold: `audit-${g}`, shut: SHUT.includes(g),
        note: off.length ? `${values.length - off.length}/${values.length}` : undefined,
        items: values.map((v) => {
          const on = !off.includes(v);
          const alone = on && off.length === values.length - 1;
          return {
            key: `${g}:${v}`, label: groupLabel(g, v), check: on, testId: `audit-${g}-${v}`,
            onClick: () => set(on ? [...off, v] : off.filter((x) => x !== v)),
            // this one alone; once more: all again
            onOnly: () => set(alone ? [] : values.filter((x) => x !== v)),
          };
        }),
      };
    }),
  ];

  const storage = useStorageDialog('audit');
  usePageActions('audit', [
    filtered && { key: 'clear', icon: <IconX />, label: t('audit.clearFilters'), testId: 'audit-clear', onClick: clear },
    { key: 'refresh', icon: <IconRotateCw />, label: t('audit.refresh'), testId: 'audit-refresh', disabled: loading && !records.length, onClick: refresh },
    { key: 'auto', icon: <IconActivity />, label: t('audit.autoRefresh'), testId: 'audit-auto', active: auto, onClick: () => setAuto(!auto) },
    { key: 'export', icon: <IconDownload />, label: t('audit.exportCsv'), testId: 'audit-export', onClick: () => { window.location.href = auditExportUrl(filter, 'csv'); } },
    storage.action,
  ]);

  return (
    <div className="hy-page audit-page" data-testid="audit-page">
      <AreaList groups={directory} />
      <AuditSummary stats={stats} loading={statsLoading} />

      <Card noPadding title={t('audit.flows')} count={records.length}>
        {error && <div className="audit-note error">{error}</div>}
        <Table
          id="audit"
          columns={columns}
          data={records}
          rowKey={(r) => r.id}
          paginate={false}
          emptyText={loading ? t('audit.loading') : t('audit.empty')}
          onRowClick={(r, _i, origin) => detail.show(r, origin)}
        />
        {(cursor || truncated) && (
          <div className="audit-more">
            {truncated && <span className="muted">{t('audit.truncated')}</span>}
            {cursor && <Button onClick={() => load(true)} loading={loading} data-testid="audit-more">{t('audit.loadMore')}</Button>}
          </div>
        )}
      </Card>

      <AuditDetail {...detail.modalProps} record={detail.data} />
      {storage.dialog}
    </div>
  );
}

function AuditSummary({ stats, loading }: { stats: AuditStats | null; loading: boolean }) {
  const { t } = useTranslation();
  if (!stats) {
    return loading ? <Card><div className="audit-summary-wait muted" data-testid="audit-summary-loading">{t('audit.loading')}</div></Card> : null;
  }
  const top = (title: string, list?: { key: string; bytes: number; ip?: string }[], addr = false, name?: (k: string) => string) => {
    const shown = (list || []).filter((x) => x.bytes > 0); // a refused sign-in moved nothing
    return <div className="audit-top">
      <div className="audit-top-title">{title}</div>
      {shown.slice(0, 5).map((x) => (
        <div className="audit-top-row" key={x.key}>
          <span className="audit-top-key">{(x.ip || addr) && <IPFlag addr={x.ip || x.key} />}{x.key ? (name ? name(x.key) : x.key) : '—'}</span>
          <span className="muted num">{fmtBytes(x.bytes)}</span>
        </div>
      ))}
      {!shown.length && <div className="muted">—</div>}
    </div>;
  };
  return (
    <Card>
      <div className="audit-summary" data-testid="audit-summary">
        <div className="audit-totals">
          <div><div className="audit-top-title">{t('audit.flows')}</div><div className="audit-big">{stats.flows.toLocaleString()}</div></div>
          <div><div className="audit-top-title">{t('audit.up')}</div><div className="audit-big">{fmtBytes(stats.up)}</div></div>
          <div><div className="audit-top-title">{t('audit.down')}</div><div className="audit-big">{fmtBytes(stats.down)}</div></div>
        </div>
        {top(t('audit.topUsers'), stats.top_users)}
        {top(t('audit.topSources'), stats.top_sources, true)}
        {top(t('audit.topHosts'), stats.top_destinations)}
        {top(t('audit.topApps'), stats.top_apps, false, appName)}
      </div>
      {(stats.truncated || stats.hourly) && (
        <div className="audit-summary-note muted" data-testid="audit-summary-note">
          {stats.truncated ? t('audit.statsTruncated', { n: (stats.scanned ?? 0).toLocaleString() }) : t('audit.statsHourly')}
        </div>
      )}
    </Card>
  );
}

/** When it began, and how long it lasted. */
function TimeCell({ r }: { r: AuditRecord }) {
  return (
    <span className="audit-addr">
      <span className="mono nowrap">{fmtTime(r.start)}</span>
      <span className="muted nowrap audit-dur">{fmtDur(Math.max(0, r.end - r.start))}{r.partial ? ' …' : ''}</span>
    </span>
  );
}

/** Transport, and the application protocol when it was told. */
function ProtoCell({ r }: { r: AuditRecord }) {
  if (!r.app) return <span className="mono">{r.proto.toUpperCase()}</span>;
  return <span className="nowrap"><b>{appName(r.app)}</b> <span className="mono muted">{r.proto.toUpperCase()}</span></span>;
}

/** Who: the user (when any), the client address, and where it came in. */
function Source({ r }: { r: AuditRecord }) {
  const { t } = useTranslation();
  const via = [r.src_node && t('audit.viaNode', { node: r.src_node }), r.in_iface].filter(Boolean).join(' · ');
  // a VPN client: where it connects from, then its tunnel address
  const main = r.src_peer || r.src;
  return (
    <span className="audit-addr">
      {r.user && <span className="nowrap"><b>{r.user}</b>{r.entry && <span className="muted audit-entry" data-testid="audit-entry">{r.entry}</span>}</span>}
      {main && <span className={r.user ? 'mono muted nowrap' : 'mono nowrap'}><IPFlag addr={main} />{main}</span>}
      {r.src_peer && r.src && <span className="mono muted nowrap" data-testid="audit-tunnel">{t('audit.tunnelAddr', { addr: hostOf(r.src) })}</span>}
      {via && <span className="muted nowrap">{via}</span>}
      {!r.user && !r.src && !via && <span className="muted">—</span>}
    </span>
  );
}

/** Inbound interface and source MAC (forwarded traffic). */
function Link({ r }: { r: AuditRecord }) {
  if (!r.in_iface && !r.src_mac) return <span className="muted">—</span>;
  return <span className="mono nowrap">{[r.in_iface, r.src_mac].filter(Boolean).join(' · ')}</span>;
}

const TERM_TONE: Record<string, 'red' | 'blue' | 'muted' | 'green'> = { deny: 'red', exit: 'blue', iface: 'green', default: 'muted' };

/** The policy outcome: its terminal and the rules that led there. */
function PolicyCell({ r }: { r: AuditRecord }) {
  const { t } = useTranslation();
  if (!r.terminal && !r.rule) return <span className="muted">—</span>;
  const why = r.reason ? t(`audit.reason.${r.reason}`, { defaultValue: r.reason }) : '';
  return (
    <span className="audit-addr" title={why || undefined}>
      {/* the exit has its own column */}
      {r.terminal && (r.terminal !== 'exit' || !(r.rule || why)) && <span><Badge variant={TERM_TONE[r.terminal] ?? 'muted'}>{t(`policy.termKind.${r.terminal}`, { defaultValue: r.terminal })}</Badge></span>}
      {r.rule ? <span className="muted nowrap">{r.rule}</span> : why && <span className="muted nowrap">{why}</span>}
    </span>
  );
}
function Dest({ r }: { r: AuditRecord }) {
  const host = r.dst_host || (r.dst ? hostOf(r.dst) : '');
  const ip = r.dst_ip && r.dst_ip !== host ? r.dst_ip : '';
  const port = r.dst ? r.dst.slice(r.dst.lastIndexOf(':') + 1) : '';
  return (
    <span className="audit-addr">
      {host && <span className="nowrap">{isIPLiteral(host) && <IPFlag addr={host} />}<b>{host}</b>{port && <span className="muted">:{port}</span>}</span>}
      {ip && <span className="mono muted nowrap"><IPFlag addr={ip} />{ip}</span>}
      {r.error && <span className="audit-why" title={r.error} data-testid="audit-why">{r.error}</span>}
    </span>
  );
}

function ExitCell({ r }: { r: AuditRecord }) {
  const { t } = useTranslation();
  if (r.exit === 'node' && r.exit_path) {
    return (
      <span className="audit-addr">
        <span className="audit-path">{r.exit_path.split('/').map((h, i) => <span key={i} className="audit-hop">{h}</span>)}</span>
        {r.exit_mode && <span className="muted nowrap">{t(`audit.mode.${r.exit_mode}`, { defaultValue: r.exit_mode })}</span>}
      </span>
    );
  }
  // a refused sign-in went nowhere
  if (r.result === 'refused' && !r.dst) return <span className="muted">—</span>;
  return <span className="nowrap">{t(`audit.exitKind.${r.exit || 'direct'}`)}</span>;
}

function Egress({ r }: { r: AuditRecord }) {
  if (!r.egress_iface && !r.egress_src) return <span className="muted">—</span>;
  return <span className="mono nowrap">{[r.egress_iface, r.egress_src].filter(Boolean).join(' · ')}</span>;
}

function ResultBadge({ r }: { r: AuditRecord }) {
  const { t } = useTranslation();
  const res = r.result || 'ok';
  const v = res === 'ok' ? 'green' : res === 'blocked' ? 'orange' : 'red';
  return <Badge variant={v}>{t(`audit.res.${res}`)}</Badge>;
}

function AuditDetail({ open, onClose, animateFrom, record: r }: { open: boolean; onClose: () => void; animateFrom?: { x: number; y: number }; record?: AuditRecord }) {
  const { t } = useTranslation();
  if (!r) return null;
  const mono = (x?: string) => x && <span className="mono">{x}</span>;
  // only what is known of this flow
  const known: [string, ReactNode][] = [
    [t('audit.start'), mono(fmtTime(r.start))],
    [t('audit.end'), mono(fmtTime(r.end) + (r.partial ? ` (${t('audit.ongoing')})` : ''))],
    [t('audit.duration'), fmtDur(Math.max(0, r.end - r.start))],
    [t('audit.proto'), r.app ? `${appName(r.app)} · ${r.proto.toUpperCase()}` : r.proto.toUpperCase()],
    [t('audit.inbound'), t(`audit.in.${r.inbound}`, { defaultValue: r.inbound })],
    [t('audit.user'), r.user],
    [t('audit.entry'), r.entry],
    [t('audit.sourceAddr'), mono(r.src)],
    [t('audit.peerAddr'), mono(r.src_peer)],
    [t('audit.fromNode'), r.src_node],
    [t('audit.inIface'), r.in_iface],
    [t('audit.srcMac'), mono(r.src_mac)],
    [t('audit.requested'), mono(r.dst)],
    [t('audit.host'), r.dst_host !== hostOf(r.dst) && r.dst_host],
    [t('audit.dialled'), mono(r.dst_ip)],
    [t('audit.policy'), (r.terminal || r.rule) && <PolicyCell r={r} />],
    [t('audit.reasonTitle'), r.rule && r.reason && t(`audit.reason.${r.reason}`, { defaultValue: r.reason })],
    [t('audit.exit'), r.exit && !(r.result === 'refused' && !r.dst) && <ExitCell r={r} />],
    [t('audit.egress'), (r.egress_iface || r.egress_src) && <Egress r={r} />],
    [t('audit.up'), fmtBytes(r.up || 0)],
    [t('audit.down'), fmtBytes(r.down || 0)],
    [t('audit.result'), <ResultBadge r={r} />],
  ];
  const items = known.filter(([, v]) => v) as DetailItem[];
  return (
    <Modal open={open} onClose={onClose} animateFrom={animateFrom} wide title={t('audit.flow')}
      footer={<><span className="spacer" /><Button onClick={onClose}>{t('app.close')}</Button></>}>
      <div data-testid="audit-detail">
        {r.error && <div className="audit-error" data-testid="audit-error">{r.error}</div>}
        <DetailGrid items={items} variant="plain" columns={3} />
        <div className="audit-geo">
          <GeoBlock title={t('audit.source')} addr={r.src_peer || r.src} />
          <GeoBlock title={t('audit.destination')} addr={r.dst_ip || r.dst_host} />
        </div>
      </div>
    </Modal>
  );
}

/** Location of an address in the flow details; nothing without geo data. */
function GeoBlock({ title, addr }: { title: string; addr?: string }) {
  const { i18n } = useTranslation();
  const ip = hostOf(addr);
  const geo = useGeo(ip && isIPLiteral(ip) ? ip : undefined, i18n.language);
  if (!geo || (!geo.country && !geo.org)) return null;
  return (
    <div className="audit-geo-block">
      <div className="audit-top-title">{title} · <span className="mono">{ip}</span></div>
      <GeoDetails geo={geo} />
    </div>
  );
}