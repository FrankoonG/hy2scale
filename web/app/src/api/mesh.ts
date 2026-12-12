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

// Public services. The web UI shows only whether this node (and each
// network) uses them and which list is in use; the API also carries the
// services, their health and custom endpoints (not shown, kept for later).

export type RendezvousKind = 'dht' | 'nostr' | 'mqtt' | 'stun';

export interface PublicHealth {
  last_ok: string | null;
  latency_ms: number | null;
  error: string;
  checked?: string | null;
}

export interface RendezvousEndpoint {
  id: string;
  kind: RendezvousKind;
  address: string;
  status: 'allowed' | 'needs_permission';
  custom: boolean;
  enabled: boolean;
  denied?: boolean;
  health: PublicHealth | null;
}

export interface RendezvousNetwork { id: string; name: string; public: boolean }

/** One kind of service as a whole; locked: none of it may be used here. */
export interface RendezvousKindView { kind: RendezvousKind; enabled: boolean; locked: boolean; count: number }

export interface GitHubAddress { address: string; origin: boolean; health: PublicHealth | null }

/** The list in use, and the GitHub addresses it is fetched through. */
export interface PublicGitHub {
  raw: GitHubAddress[];
  release: GitHubAddress[];
  /** local: the user's own file; signed: the published list; builtin */
  source: 'local' | 'signed' | 'builtin';
  /** the local file exists but is not a valid list */
  local_error: string;
  /** the newest accepted published list (0: none yet) */
  sequence: number;
  expires: string | null;
  last_check: string | null;
  error: string;
}

export interface Rendezvous {
  /** this node never uses public services */
  never_public: boolean;
  permission_mode: 'release' | 'dev';
  endpoints: RendezvousEndpoint[];
  kinds: RendezvousKindView[];
  networks: RendezvousNetwork[];
  github: PublicGitHub;
  /** the list's public-IP lookups (STUN, then HTTPS) */
  ip_servers: string[];
}

const pub = '/mesh/public';
export const getRendezvous = () => api<Rendezvous>(pub);
export const refreshPublicList = () => api<void>(`${pub}/refresh`, { method: 'POST' });
export const setNeverPublic = (never_public: boolean) =>
  api<void>(pub, { method: 'PATCH', body: JSON.stringify({ never_public }) });
export const setRendezvousKind = (kind: RendezvousKind, enabled: boolean) =>
  api<void>(`${pub}/kinds/${kind}`, { method: 'PATCH', body: JSON.stringify({ enabled }) });
/** A network's own public-services setting (creator and admins). */
export const setMeshPublic = (id: string, on: boolean) =>
  api<void>(`/mesh/networks/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ public: on }) });
