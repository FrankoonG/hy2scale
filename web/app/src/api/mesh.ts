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
