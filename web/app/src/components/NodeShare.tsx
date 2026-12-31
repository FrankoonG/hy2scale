import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { QRCodeCanvas } from 'qrcode.react';
import { Button, FormGroup, HoverCard, Input, MenuCheck, MenuRadioItem, Modal, SegmentedControl, Toggle, useToast } from '@hy2scale/ui';
import * as api from '@/api';
import { useNodeStore } from '@/store/node';
import { copyToClipboard } from '@/utils/clipboard';
import { SELF_KEY } from '@/utils/nodeKeys';
import { joinAddr } from '@/utils/nodeLink';
import { coverPassword, hy2LinkOf, scaleLinkOf, shareAddrs, shareFormats, viaOf, type ShareFormat, type ShareSource } from '@/utils/shareLink';

interface Shared {
  src?: ShareSource;
  /** its CA certificate, which no link holds */
  ca: boolean;
  /** this node: the hosts offered while none is given */
  hosts?: string[];
}

/**
 * What a link of the node holds: this node (SELF_KEY) at its public
 * addresses, or a node configured here as its entry has it. `host` and
 * `insecure` are this node's only: whom it is shared with decides them.
 */
function useShared(target: string | null, host = '', insecure = true): Shared {
  const node = useNodeStore((s) => s.node);
  const topology = useNodeStore((s) => s.topology);
  const isSelf = target === SELF_KEY;
  const { data: settings } = useQuery({ queryKey: ['settings'], queryFn: api.getUISettings, enabled: isSelf });
  const { data: clients } = useQuery({ queryKey: ['clients'], queryFn: api.getClients, enabled: !!target && !isSelf });
  if (!target) return { ca: false };
  if (!isSelf) {
    const c = clients?.find((x) => x.name === target);
    if (!c) return { ca: false };
    return {
      ca: !!c.ca,
      src: {
        name: c.name, addrs: shareAddrs(c.addrs?.length ? c.addrs : c.addr ? [c.addr] : []), via: viaOf(c.punch?.signal),
        password: c.password, sni: c.sni || undefined, insecure: c.insecure || undefined,
      },
    };
  }
  const self = topology.find((n) => n.is_self);
  const [, bound = '', port = '5565'] = (node?.server?.listen || '').match(/^(.*):([^:]*)$/) || [];
  const ip = bound.replace(/^\[|\]$/g, '');
  const any = !ip || /^[0.:]+$/.test(ip);
  // a bound address is its only one; else the public host setting, else every
  // public egress address (never the browser's host: through a remote session
  // that is the managing node's)
  const hosts = !any ? [ip] : settings?.public_host ? [settings.public_host]
    : [self?.egress?.ipv4, self?.egress?.ipv6].filter((f) => f?.ok && f.ip).map((f) => f!.ip!);
  // the nodes it is connected to can signal a punch to it
  const direct = [...(self?.children || []), ...topology.filter((n) => !n.is_self)];
  const via = settings?.accept_punch
    ? [...new Set(direct.filter((n) => n.connected && !n.native && !n.disabled).map((n) => n.name))].slice(0, 8) : [];
  return {
    ca: false, hosts,
    src: node ? {
      name: node.node_id || node.name || 'self', addrs: shareAddrs((host.trim() ? [host.trim()] : hosts).map((h) => joinAddr(h, port))), via,
      password: node.server?.password || '', insecure: insecure || undefined,
    } : undefined,
  };
}

/** A link as a QR code; a click copies the link. On a canvas: Dark Reader leaves its colours. */
function LinkCode({ link, size, onCopy }: { link: string; size: number; onCopy: () => void }) {
  const { t } = useTranslation();
  return (
    <button type="button" className="share-code" onClick={onCopy} title={t('share.copy')} aria-label={t('share.copy')} data-testid="share-code" data-link={link}>
      <QRCodeCanvas value={link} size={size} bgColor="#ffffff" fgColor="#000000" level={link.length > 600 ? 'L' : 'M'} marginSize={3} />
    </button>
  );
}

function useCopyLink() {
  const { t } = useTranslation();
  const toast = useToast();
  return async (link: string) => {
    if (await copyToClipboard(link)) toast.success(t('nodes.exportCopied'));
    else toast.error(t('nodes.exportFailed'));
  };
}

/** "Share" on a node: hovering shows its QR code, a click opens the choices. */
export function NodeShareButton({ target, onOpen }: { target: string; onOpen: (anchor: { x: number; y: number }) => void }) {
  const { t } = useTranslation();
  const copy = useCopyLink();
  const { src } = useShared(target);
  const link = src ? scaleLinkOf(src) : '';
  return (
    <HoverCard side="top" className="share-card" disabled={!link}
      content={<><LinkCode link={link} size={200} onCopy={() => copy(link)} /><span className="share-note">{t('share.secret')}</span></>}>
      <Button data-testid="node-share" onClick={(ev) => {
        const r = ev.currentTarget.getBoundingClientRect();
        onOpen({ x: r.left + r.width / 2, y: r.top + r.height / 2 });
      }}>{t('share.open')}</Button>
    </HoverCard>
  );
}

interface Props {
  open: boolean;
  onClose: () => void;
  animateFrom?: { x: number; y: number };
  /** SELF_KEY or the name of a node configured here; kept while closing. */
  target: string | null;
}

/** A node as a link for another device: which kind, and which ways to it the link holds. */
export default function NodeShareModal({ open, onClose, animateFrom, target }: Props) {
  const { t } = useTranslation();
  const copy = useCopyLink();
  const isSelf = target === SELF_KEY;
  const [host, setHost] = useState('');
  // a node without a certificate from the TLS page serves a self-signed one
  const [insecure, setInsecure] = useState(true);
  const [format, setFormat] = useState<ShareFormat>('hy2scale');
  // the ways left out of a hy2scale link; the address of a Hysteria 2 link
  const [without, setWithout] = useState<string[]>([]);
  const [addr, setAddr] = useState('');
  useEffect(() => { if (open) { setHost(''); setInsecure(true); setFormat('hy2scale'); setWithout([]); setAddr(''); } }, [open]);
  const { src, ca, hosts } = useShared(target, host, insecure);

  const formats = src ? shareFormats(src) : [];
  const kind = formats.includes(format) ? format : formats[0];
  const ways = src ? [...src.addrs.map((a) => ({ id: `a:${a}`, text: a, punch: false })), ...src.via.map((v) => ({ id: `p:${v}`, text: v, punch: true }))] : [];
  const one = src?.addrs.includes(addr) ? addr : src?.addrs[0] || '';
  const link = !src || !kind ? '' : kind === 'hysteria2' ? hy2LinkOf(src, one)
    : scaleLinkOf(src, src.addrs.filter((a) => !without.includes(`a:${a}`)), src.via.filter((v) => !without.includes(`p:${v}`)));

  return (
    <Modal open={open} onClose={onClose} animateFrom={animateFrom} title={t('share.title', { name: src?.name || '' })}
      footer={<><span className="spacer" /><Button onClick={onClose}>{t('app.close')}</Button></>}>
      <div className="share-body" data-testid="node-share-dialog">
        {link ? <LinkCode link={link} size={220} onCopy={() => copy(link)} />
          : <div className="share-code empty">{src && t(!src.password ? 'nodes.passRequired' : ways.length ? 'share.none' : 'nodes.exportNotShareable')}</div>}
        <div className="share-side">
          {formats.length > 1 && (
            <SegmentedControl<ShareFormat> value={kind} onChange={setFormat} aria-label={t('nodes.importKind')} items={[
              { key: 'hy2scale', label: 'hy2scale', testId: 'share-hy2scale' },
              { key: 'hysteria2', label: 'Hysteria 2', testId: 'share-hysteria2' },
            ]} />
          )}
          {isSelf && (
            <>
              <FormGroup label={t('nodes.shareHost')}>
                <Input value={host} onChange={(e) => setHost(e.target.value)} placeholder={hosts?.join(', ') || t('nodes.shareHostNone')} data-testid="share-host" />
              </FormGroup>
              <Toggle checked={insecure} onChange={(e) => setInsecure(e.target.checked)} label={t('nodes.skipVerify')} data-testid="share-insecure" />
            </>
          )}
          {kind === 'hy2scale' && ways.length > 1 && (
            <div className="share-ways" data-testid="share-ways">
              {ways.map((w) => (
                <MenuCheck key={w.id} checked={!without.includes(w.id)} testId={`share-way-${w.id}`}
                  onChange={(on) => setWithout((prev) => (on ? prev.filter((x) => x !== w.id) : [...prev, w.id]))}>
                  {w.punch ? t('share.via', { name: w.text }) : <span className="mono">{w.text}</span>}
                </MenuCheck>
              ))}
            </div>
          )}
          {kind === 'hysteria2' && src!.addrs.length > 1 && (
            <div className="share-ways" role="menu" data-testid="share-ways">
              {src!.addrs.map((a) => (
                <MenuRadioItem key={a} checked={a === one} onClick={() => setAddr(a)}><span className="mono">{a}</span></MenuRadioItem>
              ))}
            </div>
          )}
          {link && <button type="button" className="share-link" onClick={() => copy(link)} title={t('share.copy')} data-testid="share-link">{coverPassword(link)}</button>}
          {link && <span className="share-note">{t('share.secret')}</span>}
          {link && ca && <span className="share-note">{t('share.noCa')}</span>}
        </div>
      </div>
    </Modal>
  );
}