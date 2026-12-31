import { buildScaleLink } from './nodeLink';
import { canExportAsHy2Url } from './buildHy2Url';

/**
 * Links that carry a node to another device. It may be reached in several
 * ways: at each of its addresses, and by a punch signalled through a node
 * next to it. A hy2scale link holds any of them at once; a Hysteria 2 link,
 * which other apps read too, holds one address. The desktop app has the same.
 */

export interface ShareSource {
  /** the node's own name: a punch's signalling path ends with it */
  name: string;
  addrs: string[];
  /** nodes the target is met through when punching */
  via: string[];
  password: string;
  sni?: string;
  insecure?: boolean;
}

export type ShareFormat = 'hy2scale' | 'hysteria2';

/** The addresses another device can use: without the local interface they are dialled from. */
export const shareAddrs = (addrs: string[]) => [...new Set(addrs.map((a) => a.replace(/#.*$/, '')).filter((a) => canExportAsHy2Url(a)))];

/** The nodes next to the target on its signalling paths ("a/b/target" → "b"). */
export function viaOf(signal: string[] | undefined): string[] {
  const out: string[] = [];
  for (const path of signal ?? []) {
    const hops = path.split('/').filter(Boolean);
    const next = hops[hops.length - 2];
    if (next && !out.includes(next)) out.push(next);
  }
  return out;
}

/** The formats that can hold this node, the fullest first. */
export function shareFormats(s: ShareSource): ShareFormat[] {
  if (!s.password) return [];
  return s.addrs.length ? ['hy2scale', 'hysteria2'] : s.via.length ? ['hy2scale'] : [];
}

/** The hy2scale link with the chosen ways ('' when none is chosen). */
export function scaleLinkOf(s: ShareSource, addrs = s.addrs, via = s.via): string {
  if (!s.password || (!addrs.length && !via.length)) return '';
  return buildScaleLink({ name: s.name, addrs, password: s.password, sni: s.sni, insecure: s.insecure, punch: via.length ? { via } : undefined });
}

/**
 * hysteria2://password@host:port/?…#name for one address. A node hopping
 * over ports has them all in mport, with the first as the plain port for
 * apps that know no hopping.
 */
export function hy2LinkOf(s: ShareSource, addr: string): string {
  const at = addr.lastIndexOf(':');
  const hasPort = at > addr.lastIndexOf(']');
  const host = hasPort ? addr.slice(0, at) : addr;
  const ports = hasPort ? addr.slice(at + 1) : '443';
  const first = ports.split(/[,-]/)[0];
  const q = new URLSearchParams();
  if (first !== ports) q.set('mport', ports);
  if (s.sni) q.set('sni', s.sni);
  if (s.insecure) q.set('insecure', '1');
  // a space as %20: not every app reads '+' as one
  const query = q.toString().replace(/\+/g, '%20');
  return `hysteria2://${encodeURIComponent(s.password)}@${host}:${first}/${query ? `?${query}` : ''}#${encodeURIComponent(s.name)}`;
}

/** The link as shown: a password in the clear is covered. */
export const coverPassword = (link: string) => link.replace(/^(hysteria2:\/\/)[^@]*@/, '$1••••••@');