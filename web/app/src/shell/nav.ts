import {
  type IconComponent,
  IconLayoutDashboard, IconWaypoints, IconEthernetPort, IconSplit, IconUsers, IconIdCard, IconServer,
  IconSettings, IconWrench, IconClipboardList,
} from '@hy2scale/ui';

/** Navigation icons: one per page, matching what the page manages. */
export const navIcons: Record<string, IconComponent> = {
  overview: IconLayoutDashboard,   // dashboard
  nodes: IconWaypoints,            // mesh peers
  members: IconUsers,              // member networks (as in the client)
  interfaces: IconEthernetPort,    // network interfaces
  rules: IconSplit,                // traffic split by IP / domain
  users: IconIdCard,               // sign-in accounts
  proxies: IconServer,             // inbound proxy / VPN services
  tools: IconWrench,               // network tests and a terminal
  audit: IconClipboardList,        // flow records
  settings: IconSettings,
};

export const navGroups: { key: string; label?: string; items: string[] }[] = [
  { key: 'main', items: ['overview'] },
  { key: 'network', label: 'nav.groupNetwork', items: ['nodes', 'members', 'interfaces', 'rules'] },
  { key: 'access', label: 'nav.groupAccess', items: ['users', 'proxies'] },
];
export const bottomNav = ['tools', 'audit', 'settings'];
export const navKeys = [...navGroups.flatMap((g) => g.items), ...bottomNav];
export const navPath = (key: string) => `/${key}`;
