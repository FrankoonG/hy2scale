import { useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router-dom';
import { useQueryClient, type UseQueryResult } from '@tanstack/react-query';
import { useToast } from '@hy2scale/ui';
import * as api from '@/api';
import type { UISettings } from '@/api';
import { useServerForm, useServerFormInit } from '@/hooks/useFormInit';
import { signOut } from '@/hooks/authTransition';
import { sha256 } from '@/hooks/useAuth';
import { toListItems, fromListItems, type ListItem } from '@/components/OrderedList';

// Form state lives in the page (not in each tab); each card seeds its own
// fields and re-seeds only after its own save, so saving one card never
// reverts another.

/** Server defaults of the System tab's numeric fields. */
export const SYSTEM_DEFAULTS = {
  max_nested_depth: 5,
  max_response_nodes: 1024,
  max_cache_entries: 5000,
  max_response_bytes: 1048576,
  max_fetch_fan_out: 8,
  path_loss_grace_s: 15,
  dns_resolver_cache_ttl: 300,
  dns_resolver_negative_ttl: 30,
  dns_resolver_cache_size: 1024,
  dns_resolver_query_timeout_ms: 3000,
} as const;
type NumKey = keyof typeof SYSTEM_DEFAULTS;
const NESTED_KEYS: NumKey[] = ['max_nested_depth', 'max_response_nodes', 'max_cache_entries', 'max_response_bytes', 'max_fetch_fan_out'];

export interface SystemValues extends Record<NumKey, string> {
  dns: string;
  relay_admin_passthrough: boolean;
  accept_punch: boolean;
  punch_portmap: boolean;
  punch_birthday: boolean;
  bbr_profile: string;
  server_max_streams: string;
  accept_shared_users: boolean;
  derp: boolean;
  dns_resolver_enabled: boolean;
  public_method: 'public' | 'peer+public';
  public_interval: string;
  public_servers: ListItem[];
  public_host: string;
  mdns_enabled: boolean;
  mdns_name: string;
  auto_update_enabled: boolean;
  auto_update_time: string;
  auto_update_from_peers: boolean;
}

/** Default time of the daily automatic update (node local time). */
export const AUTO_UPDATE_TIME = '04:00';
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/;

const numStrings = (s?: Partial<UISettings>) =>
  Object.fromEntries((Object.keys(SYSTEM_DEFAULTS) as NumKey[]).map((k) => [k, String((s?.[k] as number) || SYSTEM_DEFAULTS[k])])) as Record<NumKey, string>;

function systemFrom(s?: UISettings): SystemValues {
  const pip = s?.public_ip;
  return {
    ...numStrings(s),
    dns: s?.dns || '',
    relay_admin_passthrough: !!s?.relay_admin_passthrough,
    accept_punch: !!s?.accept_punch,
    punch_portmap: s?.punch_portmap !== false,
    punch_birthday: s?.punch_birthday !== false,
    bbr_profile: s?.bbr_profile || '',
    server_max_streams: String(s?.server_max_streams || 1024),
    accept_shared_users: !!s?.accept_shared_users,
    derp: !!s?.derp,
    dns_resolver_enabled: !!s?.dns_resolver_enabled,
    public_method: pip?.method === 'peer+public' ? 'peer+public' : 'public',
    public_interval: String(pip?.interval || 600),
    public_servers: toListItems(pip?.servers || []),
    public_host: s?.public_host || '',
    mdns_enabled: s?.mdns_enabled !== false,
    mdns_name: s?.mdns_name || '',
    auto_update_enabled: !!s?.auto_update_enabled,
    auto_update_time: s?.auto_update_time || AUTO_UPDATE_TIME,
    auto_update_from_peers: !!s?.auto_update_from_peers,
  };
}

/** System sub-pages, each saving only its own fields. */
export type SystemSection = 'network' | 'public' | 'dns' | 'nested' | 'update';
const SECTION_KEYS: Record<SystemSection, (keyof SystemValues)[]> = {
  network: ['relay_admin_passthrough', 'accept_punch', 'punch_portmap', 'punch_birthday', 'bbr_profile', 'server_max_streams', 'derp', 'accept_shared_users', 'path_loss_grace_s',
    'public_host', 'mdns_enabled', 'mdns_name'],
  public: ['public_method', 'public_interval', 'public_servers'],
  dns: ['dns', 'dns_resolver_enabled', 'dns_resolver_cache_ttl', 'dns_resolver_negative_ttl', 'dns_resolver_cache_size', 'dns_resolver_query_timeout_ms'],
  nested: NESTED_KEYS,
  update: ['auto_update_enabled', 'auto_update_time', 'auto_update_from_peers'],
};

const intOr = (v: string, k: NumKey) => parseInt(v) || SYSTEM_DEFAULTS[k];

/** Network, DNS, nested-discovery and automatic-update sub-pages: one state, per-section saves. */
export function useSystemForm(settingsQ: UseQueryResult<UISettings>) {
  const { t } = useTranslation();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [v, setV] = useState<SystemValues>(() => systemFrom());
  const [saving, setSaving] = useState<SystemSection | null>(null);
  // After a section's save, the refetch re-seeds only that section.
  const saved = useRef<SystemSection | null>(null);
  // what the server last said, per section: the state without edits
  const [base, setBase] = useState<SystemValues | null>(null);
  const only = (f: SystemValues, sec: SystemSection) => Object.fromEntries(SECTION_KEYS[sec].map((k) => [k, f[k]])) as Partial<SystemValues>;
  const resync = useServerFormInit(settingsQ, (s) => {
    const f = systemFrom(s);
    const sec = saved.current;
    saved.current = null;
    setV((p) => (sec ? { ...p, ...only(f, sec) } : f));
    setBase((p) => (sec && p ? { ...p, ...only(f, sec) } : f));
  });
  const dirty = (sec: SystemSection) => !!base && SECTION_KEYS[sec].some((k) => JSON.stringify(v[k]) !== JSON.stringify(base[k]));
  const revert = (sec: SystemSection) => { if (base) setV((p) => ({ ...p, ...only(base, sec) })); };

  const set = <K extends keyof SystemValues>(k: K, val: SystemValues[K]) => setV((p) => ({ ...p, [k]: val }));

  const payload = (sec: SystemSection): Partial<UISettings> | null => {
    if (sec === 'public') {
      const interval = Number(v.public_interval);
      if (!/^\d+$/.test(v.public_interval.trim()) || interval < 60) {
        toast.error(t('settings.publicIpIntervalInvalid'));
        return null;
      }
      // the servers come from the project's list unless the node names its
      // own (API only, kept as they are)
      return { public_ip: { method: v.public_method, interval, servers: fromListItems(v.public_servers) } };
    }
    if (sec === 'network') {
      const host = v.public_host.trim();
      if (host && !/^(\[[0-9a-fA-F:.]+\]|[0-9a-fA-F:.]*:[0-9a-fA-F:.]*|[A-Za-z0-9.-]+)$/.test(host)) {
        toast.error(t('settings.publicHostInvalid'));
        return null;
      }
      const mdnsName = v.mdns_name.trim();
      if (mdnsName && !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(mdnsName)) {
        toast.error(t('settings.lanNameInvalid'));
        return null;
      }
      return {
        public_host: host,
        mdns_enabled: v.mdns_enabled,
        mdns_name: mdnsName,
        relay_admin_passthrough: v.relay_admin_passthrough,
        accept_punch: v.accept_punch,
        punch_portmap: v.punch_portmap,
        punch_birthday: v.punch_birthday,
        bbr_profile: v.bbr_profile,
        server_max_streams: Number(v.server_max_streams) || 1024,
        accept_shared_users: v.accept_shared_users,
        derp: v.derp,
        path_loss_grace_s: intOr(v.path_loss_grace_s, 'path_loss_grace_s'),
      };
    }
    if (sec === 'dns') {
      return {
        dns: v.dns,
        dns_resolver_enabled: v.dns_resolver_enabled,
        dns_resolver_cache_ttl: intOr(v.dns_resolver_cache_ttl, 'dns_resolver_cache_ttl'),
        dns_resolver_negative_ttl: intOr(v.dns_resolver_negative_ttl, 'dns_resolver_negative_ttl'),
        dns_resolver_cache_size: intOr(v.dns_resolver_cache_size, 'dns_resolver_cache_size'),
        dns_resolver_query_timeout_ms: intOr(v.dns_resolver_query_timeout_ms, 'dns_resolver_query_timeout_ms'),
      };
    }
    if (sec === 'update') {
      const time = v.auto_update_time.trim();
      if (!HHMM.test(time)) {
        toast.error(t('settings.autoUpdateTimeInvalid'));
        return null;
      }
      return {
        auto_update_enabled: v.auto_update_enabled,
        auto_update_time: time,
        auto_update_from_peers: v.auto_update_from_peers,
      };
    }
    return Object.fromEntries(NESTED_KEYS.map((k) => [k, intOr(v[k], k)])) as Partial<UISettings>;
  };

  // All hot-reloadable: DNS (read at handshake time), nested limits, the DNS
  // resolver (cache purged on save; upstreams = `dns`), public IP, punch,
  // the automatic-update schedule.
  const save = async (sec: SystemSection): Promise<boolean> => {
    const body = payload(sec);
    if (!body) return false;
    setSaving(sec);
    try {
      const { public_ip, ...node } = body;
      if (Object.keys(node).length > 0) await api.updateNodeSettings(node);
      if (public_ip) await api.updatePublicIPSettings(public_ip);
      toast.success(t('settings.savedHot'));
      saved.current = sec;
      resync();
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      return true;
    } catch (e: any) {
      toast.error(String(e.message || e));
      return false;
    }
    finally { setSaving(null); }
  };

  const restoreNestedDefaults = () =>
    setV((p) => ({ ...p, ...Object.fromEntries(NESTED_KEYS.map((k) => [k, String(SYSTEM_DEFAULTS[k])])) }));

  return { v, set, save, saving, dirty, revert, restoreNestedDefaults };
}
export type SystemForm = ReturnType<typeof useSystemForm>;

/** Web UI card: listen, base path, HTTPS, session timeout, how subscriptions are served. */
export function useWebForm(settingsQ: UseQueryResult<UISettings>) {
  const { t } = useTranslation();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [listen, setListen] = useState('');
  const [basePath, setBasePath] = useState('');
  const [httpsCertId, setHttpsCertId] = useState('');
  const [sessionTimeout, setSessionTimeout] = useState('12');
  // subscriptions: through other nodes (sub_no_relay off), over plain http
  const [subViaNodes, setSubViaNodes] = useState(true);
  const [subHTTP, setSubHTTP] = useState(false);
  // ports remote access opens here ("" = any free port)
  const [raPorts, setRaPorts] = useState('');
  const [saving, setSaving] = useState(false);

  const { resync, dirty, revert } = useServerForm(settingsQ, (s) => {
    setListen(s.listen || '');
    setBasePath(s.base_path || '');
    setHttpsCertId(s.https_cert_id || '');
    setSessionTimeout(String(s.session_timeout_h || 12));
    setSubViaNodes(!s.sub_no_relay);
    setSubHTTP(!!s.sub_http);
    setRaPorts(s.remote_access_ports || '');
  }, { listen, basePath, httpsCertId, sessionTimeout, subViaNodes, subHTTP, raPorts });

  const save = async (): Promise<boolean> => {
    setSaving(true);
    try {
      await api.updateWebSettings({
        listen, base_path: basePath,
        https_cert_id: httpsCertId, session_timeout_h: parseInt(sessionTimeout) || 12,
        sub_no_relay: !subViaNodes, sub_http: subHTTP,
        remote_access_ports: raPorts.trim(),
      });
      toast.success(t('settings.saved'));
      resync();
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      return true;
    } catch (e: any) {
      toast.error(String(e.message || e));
      return false;
    }
    finally { setSaving(false); }
  };

  return {
    listen, setListen, basePath, setBasePath,
    httpsCertId, setHttpsCertId, sessionTimeout, setSessionTimeout,
    subViaNodes, setSubViaNodes, subHTTP, setSubHTTP, raPorts, setRaPorts, save, saving, dirty, revert,
  };
}
export type WebForm = ReturnType<typeof useWebForm>;

/** Change username / password (then log out). */
export function usePasswordForm() {
  const { t } = useTranslation();
  const toast = useToast();
  const navigate = useNavigate();
  const [curPw, setCurPw] = useState('');
  const [newUser, setNewUser] = useState('');
  const [newPw, setNewPw] = useState('');
  const [confirmPw, setConfirmPw] = useState('');
  const [saving, setSaving] = useState(false);

  const save = async (): Promise<boolean> => {
    if (!curPw) { toast.error(t('settings.passwordRequired')); return false; }
    if (!newUser && !newPw) { toast.error(t('settings.enterNewCreds')); return false; }
    if (newPw && newPw !== confirmPw) { toast.error(t('error.passwordMismatch')); return false; }
    setSaving(true);
    try {
      const curHash = await sha256(curPw);
      const newHash = newPw ? await sha256(newPw) : undefined;
      await api.changePassword({ current_password: curHash, new_username: newUser || undefined, new_password: newHash });
      toast.success(t('settings.passwordUpdated'));
      setTimeout(() => signOut(navigate), 2000);
      return true;
    } catch (e: any) {
      toast.error(String(e.message || e));
      return false;
    }
    finally { setSaving(false); }
  };

  const dirty = !!(curPw || newUser || newPw || confirmPw);
  const revert = () => { setCurPw(''); setNewUser(''); setNewPw(''); setConfirmPw(''); };

  return { curPw, setCurPw, newUser, setNewUser, newPw, setNewPw, confirmPw, setConfirmPw, save, saving, dirty, revert };
}
export type PasswordForm = ReturnType<typeof usePasswordForm>;
