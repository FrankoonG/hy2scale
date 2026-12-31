import type { TopologyNode } from '@/api';

/** Row / selection key of the local node in the Nodes list and graph. */
export const SELF_KEY = '__self__';

/** Configured on this node: a peer it dials. One that dialled in has its
 *  settings on its own side, one further away on the node before it. */
export const isOwnNode = (n: TopologyNode, key: string) => !n.is_self && !key.includes('/') && n.direction !== 'inbound';
