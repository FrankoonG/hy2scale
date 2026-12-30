import {
  type IconComponent,
  IconLayoutDashboard, IconWaypoints, IconEthernetPort, IconSplit, IconUsers, IconCircleUser, IconServer, IconPlug,
  IconShieldCheck, IconScrollText, IconSettings, IconWrench, IconClipboardList,
} from '@hy2scale/ui';

/** Navigation icons: one per page, matching what the page manages. */
export const navIcons: Record<string, IconComponent> = {
  overview: IconLayoutDashboard,   // dashboard
  nodes: IconWaypoints,            // mesh peers
  members: IconUsers,              // member networks (as in the client)
  interfaces: IconEthernetPort,    // network interfaces
  rules: IconSplit,                // traffic split by IP / domain
  users: IconCircleUser,           // sign-in accounts
  proxies: IconServer,             // inbound proxy / VPN services
  endpoints: IconPlug,             // WireGuard endpoints
  tls: IconShieldCheck,            // certificates
  tools: IconWrench,               // network tests and a terminal
  audit: IconClipboardList,        // flow records
  logs: IconScrollText,
  settings: IconSettings,
};

export const navGroups: { key: string; label?: string; items: string[] }[] = [
  { key: 'main', items: ['overview'] },
  { key: 'network', label: 'nav.groupNetwork', items: ['nodes', 'members', 'interfaces', 'rules'] },
  { key: 'access', label: 'nav.groupAccess', items: ['users', 'proxies', 'endpoints', 'tls'] },
];
export const bottomNav = ['tools', 'audit', 'logs', 'settings'];
export const navKeys = [...navGroups.flatMap((g) => g.items), ...bottomNav];
export const navPath = (key: string) => `/${key}`;
