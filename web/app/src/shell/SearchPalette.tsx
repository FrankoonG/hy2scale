import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import clsx from 'clsx';
import { motion } from 'framer-motion';
import { IconConditionSet, IconFolderOpen, IconPlug, IconPolicySet, IconSearch, IconShieldCheck } from '@hy2scale/ui';
import * as api from '@/api';
import { getMeshNetworks } from '@/api/mesh';
import { DEFAULT_GROUP, getPolicy } from '@/api/policy';
import { groupsOf } from '@/components/policy/groups';
import { useNodeStore } from '@/store/node';
import { useSearchScope } from '@/store/searchScope';
import { SELF_KEY } from '@/utils/nodeKeys';
import { navIcons, navKeys, navPath } from './nav';

interface Item { key: string; group: string; label: ReactNode; sub?: ReactNode; text: string; icon?: ReactNode; run: () => void }

const MAX = 40;
const FRESH = { staleTime: 30_000, retry: false } as const;
const PROXIES = ['hy2', 'socks5', 'http', 'ss', 'trojan', 'l2tp', 'ikev2', 'openvpn', 'wg'];
const TOOLS = ['ping', 'mtr', 'speed', 'terminal'];
const SETTINGS: [string, string][] = [
  ['network', 'settings.network'], ['dns', 'settings.dnsTab'], ['public', 'settings.publicTab'], ['nested', 'settings.nestedTab'], ['web', 'settings.web'],
  ['account', 'settings.account'], ['tls', 'settings.tls'], ['logs', 'settings.logs'], ['upgrade', 'settings.upgrade'], ['maintenance', 'settings.maintenance'], ['about', 'settings.about'],
];

/**
 * The search (Ctrl K). On a page with objects of its own, the page's tag
 * stands before the input and the search covers that page (a page that is
 * one long list is filtered as you type). Backspace at the start of the
 * input removes the tag, as it would a character, and the search covers
 * everything. It only takes you somewhere; it does nothing else.
 */
export default function SearchPalette({ page, onClose }: { page: string; onClose: () => void }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const results = useSearchScope((x) => x.results);
  const filter = useSearchScope((x) => x.filter);
  const pageName = filter?.name ?? t(`nav.${page}`);
  const [scoped, setScoped] = useState(!!results || !!filter);
  const filters = scoped && !!filter;
  const [q, setQ] = useState(() => filter?.query ?? '');
  const [sel, setSel] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);
  useEffect(() => { const el = input.current; if (el) { el.focus(); el.setSelectionRange(el.value.length, el.value.length); } }, []);
  // a filtered page follows the typing at once
  const type = (v: string) => { setQ(v); if (filters) filter.setQuery(v); };
  const untag = () => { if (filters) filter.setQuery(''); setScoped(false); };

  const all = !scoped;
  const node = useNodeStore((s) => s.node);
  const paths = useNodeStore((s) => s.exitPaths);
  const { data: nets } = useQuery({ queryKey: ['mesh'], queryFn: getMeshNetworks, enabled: all, ...FRESH });
  const { data: ifaces } = useQuery({ queryKey: ['ifaces'], queryFn: api.listInterfaces, enabled: all, ...FRESH });
  const { data: policy } = useQuery({ queryKey: ['policy'], queryFn: getPolicy, enabled: all, ...FRESH });
  const { data: users } = useQuery({ queryKey: ['users'], queryFn: api.getUsers, enabled: all, ...FRESH });
  const { data: wg } = useQuery({ queryKey: ['wireguard'], queryFn: api.getWireGuard, enabled: all, ...FRESH });
  const { data: certs } = useQuery({ queryKey: ['certs'], queryFn: api.getCerts, enabled: all, ...FRESH });

  const items = useMemo<Item[]>(() => {
    const go = (key: string, state?: unknown) => () => { onClose(); navigate(navPath(key), state ? { state } : undefined); };
    const icon = (key: string) => { const Icon = navIcons[key]; return <Icon size={14} />; };
    const out: Item[] = [];
    const add = (key: string, id: string, label: string, state: unknown, more: { sub?: string; icon?: ReactNode; group?: string } = {}) => out.push({
      key: `${key}:${id}`, group: more.group ?? t(`nav.${key}`), label, sub: more.sub, text: [label, more.sub].filter(Boolean).join(' '), icon: more.icon ?? icon(key), run: go(key, state),
    });
    for (const k of navKeys) out.push({ key: `page:${k}`, group: t('search.pages'), label: t(`nav.${k}`), text: t(`nav.${k}`), icon: icon(k), run: go(k) });
    if (node) add('nodes', SELF_KEY, node.name || node.node_id, { select: SELF_KEY });
    for (const p of paths) add('nodes', p, p, { select: p });
    for (const n of nets || []) {
      add('members', n.id, n.name, { net: n.id }, { sub: [n.ipv4_prefix, n.ipv6_prefix].filter(Boolean).join(' · ') });
      for (const m of n.members || []) {
        add('members', `${n.id}/${m.device}`, m.name || m.device.slice(0, 12), { net: n.id, member: m.device }, { sub: [n.name, m.ipv4, m.ipv6].filter(Boolean).join(' · ') });
      }
    }
    for (const x of ifaces?.interfaces || []) add('interfaces', x.name, x.name, { select: x.name });
    for (const g of groupsOf(policy, t)) {
      const own = g.id !== DEFAULT_GROUP;
      const where = (kind: string) => (own ? `${g.name} · ${t(kind)}` : t(kind));
      if (own) add('rules', g.id, g.name, { openGroup: g.id }, { sub: t('policy.group.kind'), icon: <IconFolderOpen size={14} /> });
      for (const s of g.policies) add('rules', `${g.id}|${s.id}`, s.name, { openGroup: g.id, openSet: s.id }, { sub: where('policy.kindPolicy'), icon: <IconPolicySet size={14} /> });
      for (const s of g.conditions) add('rules', `${g.id}|${s.id}`, s.name, { openGroup: g.id, openSet: s.id }, { sub: where('policy.kindCondition'), icon: <IconConditionSet size={14} /> });
    }
    for (const u of users || []) add('users', u.id, u.username, { open: u.id });
    for (const k of PROXIES) add('proxies', k, t(k === 'wg' ? 'proxies.wireguard' : `proxies.${k}`), { tab: k });
    for (const p of wg?.peers || []) add('proxies', `wg/${p.name}`, p.name, { tab: 'wg', select: p.name }, { group: t('proxies.wireguard'), icon: <IconPlug size={14} /> });
    for (const c of certs || []) add('settings', `tls/${c.id}`, c.name || c.id, { settingsTab: 'tls', open: c.id }, { group: t('settings.tls'), icon: <IconShieldCheck size={14} /> });
    for (const k of TOOLS) add('tools', k, t(`tools.${k}`), { tab: k });
    for (const [k, label] of SETTINGS) add('settings', k, t(label), { settingsTab: k });
    return out;
  }, [node, paths, nets, ifaces, policy, users, wg, certs, t, navigate, onClose]);

  const s = q.trim().toLowerCase();
  const shown: Item[] = useMemo(() => {
    if (filters) return [];
    if (scoped && results) return results(s).slice(0, MAX).map((x) => ({ ...x, group: '', text: '', run: () => { onClose(); x.run(); } }));
    return (s ? items.filter((i) => i.text.toLowerCase().includes(s)) : items.filter((i) => i.key.startsWith('page:'))).slice(0, MAX);
  }, [items, s, scoped, filters, results, onClose]);
  useEffect(() => setSel(0), [s, scoped]);
  useEffect(() => { list.current?.querySelector('.palette-item.on')?.scrollIntoView({ block: 'nearest' }); }, [sel]);

  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.nativeEvent.isComposing) return; // an input method's own keys
    const el = e.currentTarget;
    if (e.key === 'Escape') { e.stopPropagation(); onClose(); }
    else if (e.key === 'Tab') e.preventDefault();
    else if (e.key === 'Backspace' && scoped && el.selectionStart === 0 && el.selectionEnd === 0) { e.preventDefault(); untag(); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); setSel((v) => Math.max(0, Math.min(v + 1, shown.length - 1))); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setSel((v) => Math.max(v - 1, 0)); }
    else if (e.key === 'Enter') { if (filters) onClose(); else shown[sel]?.run(); }
  };

  let lastGroup = '';
  return createPortal(
    <motion.div className="palette-veil" onMouseDown={onClose}
      initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.16 }}>
      <motion.div className="palette" role="dialog" aria-label={t('search.title')} onMouseDown={(e) => e.stopPropagation()} data-testid="search-palette"
        initial={{ opacity: 0, scale: 0.96, y: -10 }} animate={{ opacity: 1, scale: 1, y: 0 }} exit={{ opacity: 0, scale: 0.96, y: -10 }}
        transition={{ duration: 0.2, ease: [0.22, 1, 0.36, 1] }}>
        <div className={clsx('palette-q', filters && 'alone')}><IconSearch size={16} />
          {scoped && <button type="button" className="palette-scope" tabIndex={-1} title={t('search.everywhere')} data-testid="search-scope"
            onClick={() => { untag(); input.current?.focus(); }}>{pageName}</button>}
          <input ref={input} value={q} onChange={(e) => type(e.target.value)} onKeyDown={onKey} data-testid="search-input" spellCheck={false} autoComplete="off"
            aria-label={t('search.title')} placeholder={scoped ? t('search.inPage', { page: pageName }) : t('search.placeholder')} />
          <kbd>Esc</kbd></div>
        {!filters && (
          <div className="palette-list" ref={list} role="listbox">
            {shown.length === 0 && <div className="palette-empty">{t('search.none')}</div>}
            {shown.map((i, n) => {
              const head = !!i.group && i.group !== lastGroup;
              lastGroup = i.group;
              return (
                <div key={i.key}>
                  {head && <div className="palette-grp">{i.group}</div>}
                  <div className={clsx('palette-item', n === sel && 'on')} role="option" aria-selected={n === sel} data-key={i.key}
                    onMouseMove={() => setSel(n)} onClick={i.run}>
                    {i.icon}<span className="palette-item-text"><span className="palette-item-label">{i.label}</span>{i.sub && <small>{i.sub}</small>}</span>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </motion.div>
    </motion.div>, document.body,
  );
}
