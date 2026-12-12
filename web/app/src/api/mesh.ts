import { api } from './client';

/** Member networks (core/mesh): this node is one member of each. */

export type MeshRole = 'creator' | 'admin' | 'member' | string;

export interface MeshMember {
  device: string;
  name: string;
  ipv4: string;
  ipv6: string;
  allow_exit: boolean;
  allow_relay: boolean;
  online: boolean;
  /** local | direct | relayed | offline */
  path: string;
  latency_ms: number | null;
  last_seen: string | null;
  role: MeshRole;
}

export interface MeshNetwork {
  id: string;
  name: string;
  enabled: boolean;
  allow_exit: boolean;
  allow_relay: boolean;
  state: string;
  reason?: string;
  device: string;
  ipv4: string;
  ipv6: string;
  ipv4_prefix: string;
  ipv6_prefix: string;
  members: MeshMember[] | null;
  creator: string;
  role?: MeshRole;
  my_rights: string[] | null;
  /** set when state is removed or left */
  departure?: { kind: string; author: string; target: string; at: number };
}

export type InviteExpiry = '1h' | '24h' | '7d' | 'never';

export const getMeshNetworks = () => api<MeshNetwork[]>('/mesh/networks');
export const createMeshNetwork = (name: string, ipv4_range: string) =>
  api<{ id: string }>('/mesh/networks', { method: 'POST', body: JSON.stringify({ name, ipv4_range }) });
export const joinMeshNetwork = (invite: string) =>
  api<{ id: string }>('/mesh/join', { method: 'POST', body: JSON.stringify({ invite }) });
export const meshInvite = (id: string, expires: InviteExpiry, requires_approval = false) =>
  api<{ invite: string }>(`/mesh/networks/${encodeURIComponent(id)}/invites`, { method: 'POST', body: JSON.stringify({ expires, requires_approval }) });
export const setMeshEnabled = (id: string, enabled: boolean) =>
  api<void>(`/mesh/networks/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ enabled }) });
export const leaveMeshNetwork = (id: string) =>
  api<void>(`/mesh/networks/${encodeURIComponent(id)}`, { method: 'DELETE' });

const net = (id: string) => `/mesh/networks/${encodeURIComponent(id)}`;

export interface MeshAdmission {
  id: string;
  device: string;
  /** six digits both sides compare */
  sas: string;
}

export const setMeshMemberRole = (id: string, device: string, role: 'admin' | 'member') =>
  api<void>(`${net(id)}/members/${encodeURIComponent(device)}`, { method: 'PATCH', body: JSON.stringify({ role }) });
export const removeMeshMember = (id: string, device: string) =>
  api<void>(`${net(id)}/members/${encodeURIComponent(device)}`, { method: 'DELETE' });
export const forgetMeshMember = (id: string, device: string) =>
  api<void>(`${net(id)}/members/${encodeURIComponent(device)}/forget`, { method: 'POST' });
export const transferMeshNetwork = (id: string, device: string) =>
  api<void>(`${net(id)}/transfer`, { method: 'POST', body: JSON.stringify({ device }) });
export const getMeshAdmissions = (id: string) => api<MeshAdmission[]>(`${net(id)}/admissions`);
export const resolveMeshAdmission = (id: string, admission: string, approve: boolean) =>
  api<void>(`${net(id)}/admissions/${encodeURIComponent(admission)}`, { method: 'POST', body: JSON.stringify({ approve }) });

// Public rendezvous: public services that help members meet when they share
// no hy2scale node. Control traffic only.

export type RendezvousKind = 'dht' | 'nostr' | 'mqtt' | 'stun';

export interface RendezvousHealth {
  /** last successful use, RFC 3339 */
  last_ok: string | null;
  latency_ms: number | null;
  error: string;
  /** GitHub addresses: when last tried, success or failure */
  checked?: string | null;
}

export interface RendezvousEndpoint {
  id: string;
  kind: RendezvousKind;
  /** host:port, URL or a short description (DHT: the router set) */
  address: string;
  /** allowed: may be used; needs_permission: the operator has not allowed it */
  status: 'allowed' | 'needs_permission';
  /** added by the user */
  custom: boolean;
  enabled: boolean;
  /** disabled by the maintainers' signed list */
  denied?: boolean;
  health: RendezvousHealth | null;
}

export interface RendezvousNetwork { id: string; name: string; public: boolean }

export interface GitHubAddress {
  /** "origin" (GitHub itself) or a mirror template */
  address: string;
  origin: boolean;
  health: RendezvousHealth | null;
}

/** The GitHub addresses (repository files, release downloads) and the list they brought. */
export interface PublicGitHub {
  raw: GitHubAddress[];
  release: GitHubAddress[];
  /** the list in use: the user's own file, the signed one, or the built-in copy */
  source: 'local' | 'signed' | 'builtin';
  /** the local file exists but is not a valid list */
  local_error: string;
  /** the newest accepted signed list (0: none yet) */
  sequence: number;
  expires: string | null;
  last_check: string | null;
  error: string;
}

export interface Rendezvous {
  /** this node never uses public services */
  never_public: boolean;
  github: PublicGitHub;
  /** the list's public-IP lookup servers */
  ip_servers: string[];
  /** release builds cannot enable endpoints that need permission */
  permission_mode: 'release' | 'dev';
  endpoints: RendezvousEndpoint[];
  networks: RendezvousNetwork[];
}

const pub = '/mesh/public';
export const getRendezvous = () => api<Rendezvous>(pub);
export const refreshPublicList = () => api<void>(`${pub}/refresh`, { method: 'POST' });
export const setNeverPublic = (never_public: boolean) =>
  api<void>(pub, { method: 'PATCH', body: JSON.stringify({ never_public }) });
export const setRendezvousEndpoint = (id: string, enabled: boolean) =>
  api<void>(`${pub}/endpoints/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ enabled }) });
export const addRendezvousEndpoint = (kind: 'nostr' | 'mqtt', address: string) =>
  api<RendezvousEndpoint>(`${pub}/endpoints`, { method: 'POST', body: JSON.stringify({ kind, address }) });
export const removeRendezvousEndpoint = (id: string) =>
  api<void>(`${pub}/endpoints/${encodeURIComponent(id)}`, { method: 'DELETE' });
/** A network's own public-rendezvous setting (creator and admins). */
export const setMeshPublic = (id: string, on: boolean) =>
  api<void>(`/mesh/networks/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ public: on }) });
