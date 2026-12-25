// ===== Node & Topology =====
export interface NodeConfig {
  node_id: string;
  name: string;
  exit_node: boolean;
  server: ServerConfig | null;
  version: string;
  limited: boolean;
  compat: boolean;
  hy2_user_auth: boolean;
  active_paths: Record<string, string>;
  lossless_min_version?: string;
  /** configs kept when an in-app upgrade fell back to the image's binary */
  rollback_configs?: { file: string; version: string; time: number }[];
}

export interface ServerConfig {
  listen: string;
  password: string;
  tls_cert: string;
  tls_key: string;
}

export interface Stats {
  tx_bytes: number;
  rx_bytes: number;
  tx_rate: number;
  rx_rate: number;
  conns: number;
  exit_clients: number;
}

export interface TopologyNode {
  name: string;
  addr: string;
  addrs?: string[];
  // QUIC connections to this node from its parent in the tree (one per
  // address); absent = one.
  conns?: number;
  ip_statuses?: IPStatus[];
  // who set up the live hole-punched connection(s) to this direct peer
  punched?: string[];
  // reached through node access by user (traffic only: no management)
  restricted?: boolean;
  // attached by node access by user (not registered there): gateway entry
  invisible?: boolean;
  exit_node: boolean;
  direction: 'inbound' | 'outbound' | 'local' | '';
  connected: boolean;
  disabled: boolean;
  nested: boolean;
  native: boolean;
  version?: string;
  compat?: boolean;
  incompatible?: boolean;
  conflict?: boolean;
  unsupported?: boolean;
  // Configured bandwidth ceiling (bytes/sec) for the edge between
  // this node and its parent. 0 / undefined → unknown; the graph
  // falls back to observed-peak thickness.
  max_rate?: number;
  latency_ms: number;
  tx_rate: number;
  rx_rate: number;
  via?: string;
  is_self: boolean;
  children?: TopologyNode[];
  // Selected direct-egress of this node as it reports it. undefined / null =
  // unknown (older node); a family set to null = not provided.
  egress?: NodeEgress | null;
  // egress found by this node through the peer (it does not report one)
  egress_probed?: boolean;
  // the node's attributes (e.g. shared_users: true)
  attrs?: Record<string, unknown>;
}

export interface NodeEgressFamily { ip: string; ok: boolean }
export interface NodeEgress { ipv4: NodeEgressFamily | null; ipv6: NodeEgressFamily | null }

// Whether a configured exit path can be dialed now (GET /paths/status). The
// backend applies the same rules as routing; the UI only renders it.
export interface PathStatus {
  path: string;
  ok: boolean;
  hop: number; // index of the hop that stops the path (segments as written)
  reason?: 'loop' | 'nested' | 'disabled' | 'offline';
}

export interface IPStatus {
  addr: string;
  status: string;
  latency_ms?: number;
}

// ===== Clients (Peers) =====
export interface ClientEntry {
  name: string;
  addr: string;
  addrs?: string[];
  password: string;
  /** 'user': node access by user (password = a user's hy2 password there) */
  access?: 'user';
  sni?: string;
  insecure?: boolean;
  ca?: string;
  max_tx?: number;
  max_rx?: number;
  init_stream_window?: number;
  max_stream_window?: number;
  init_conn_window?: number;
  max_conn_window?: number;
  conn_mode?: '' | 'quality' | 'aggregate';
  fast_open?: boolean;
  bbr_profile?: '' | 'standard' | 'conservative' | 'aggressive';
  disabled?: boolean;
  connected?: boolean;
  punch?: PunchConfig;
  advanced?: PeerAdvanced;
}

// Hole punching: signalling paths (fallback order, each ending at the node),
// the target's reflectors, and local bindings (each its own route).
export interface PunchConfig {
  signal: string[];
  reflectors: string[];
  binds?: string[];
  // address families tried; absent = IPv4 and IPv6 at once
  family?: 'ipv4' | 'ipv6';
  // never the birthday method with this node
  no_birthday?: boolean;
}

export interface PeerAdvanced {
  punch_retry_min?: number;
  punch_retry_max?: number;
  probe_timeout?: number;
  punch_window?: number;
  birthday_sockets?: number;
  birthday_rate?: number;
  birthday_secs?: number;
}

export interface PunchStatus {
  addr: string;
  state: 'punching' | 'connected' | 'failed' | 'waiting';
  reason?: string;
  mapping?: string;
  since: number;
  retries?: number;
}

// ===== Users =====
export type TrafficReset = '' | 'daily' | 'weekly' | 'monthly';

/** A quality exit's own settings; an absent field keeps the automatic value. */
export interface QualityTuning {
  bad_ratio?: number;
  bad_extra_ms?: number;
  loss_live?: number;
  loss_new?: number;
  stuck_ms?: number;
  baseline_min?: number;
  up_s?: number;
  stuck_up_s?: number;
  max_up_s?: number;
  standby?: number;
  /** aggregate: bulk share of the lowest-latency path (% of its peak; absent = automatic) */
  interactive_share?: number;
  /** aggregate: near paths first, far ones after this many seconds saturated (absent/0 = off) */
  far_after_s?: number;
}

export interface UserConfig {
  id: string;
  username: string;
  /** The password (group and access kinds; kept, unused, in the policy kind). */
  password: string;
  // Proxy keys this user is forbidden to authenticate on. Empty/undefined =
  // allowed everywhere. Backend short-circuits each protocol's auth path
  // when the proxy key appears in this list (hot-effective).
  proxy_disabled?: string[];
  /** group: the exit fields below; policy: password rows, each to a policy set; access: node access ('' = group). */
  exit_kind?: UserKind;
  /** policy kind: the passwords the user signs in with (shared between holders) */
  rows?: UserRow[];
  /** policy kind: row id → this node's policy set id (missing/'' = off here) */
  row_policy?: Record<string, string>;
  exit_via: string;
  exit_paths?: string[];
  exit_mode?: '' | 'quality' | 'aggregate';
  exit_quality?: QualityTuning;
  /** the exit node's interface ('eth0', 'eth0/<addr>'; '' = its own choice) */
  exit_iface?: string;
  /** a bare node name also takes its routes through one other node (absent = only a lone one) */
  exit_expand?: boolean;
  traffic_limit: number;
  /** devices signed in at once (0 / absent = no limit) */
  max_devices?: number;
  /** what a device is: 'ip' (default) or 'conn' */
  device_mode?: '' | 'ip' | 'conn';
  /** devices signed in now, as the limit counts them (only with a limit) */
  devices_used?: number;
  traffic_used: number;
  /** Rate limits in bytes per second (from / to the user); 0 = unlimited. */
  rate_up?: number;
  rate_down?: number;
  /** Automatic reset of traffic_used at 00:00 node time, by unit; '' = never (omitted on update: kept). */
  traffic_reset?: TrafficReset;
  /** Units per period, 1..1000. */
  traffic_reset_every?: number;
  /** Start date (YYYY-MM-DD): periods fall every `every` units from it. */
  traffic_reset_anchor?: string;
  /** Last reset (RFC 3339, server-managed). */
  traffic_reset_at?: string;
  /** Next automatic reset (RFC 3339, read-only). */
  traffic_reset_next?: string;
  expiry_date?: string;
  enabled: boolean;
  /** access kind: 'restricted' (default) | 'full' */
  node_access_mode?: 'restricted' | 'full';
  /** flows may not reach internal destinations */
  deny_internal?: boolean;
  /** access kind: its clients may use rooms here and at DERP nodes */
  client_channel?: boolean;
  /** Present for a user held by several nodes; traffic_used is then the total. */
  shared?: SharedInfo;
  /** The subscription: read as stored, sent as {enabled, name, no_lan}. */
  sub?: UserSubConfig;
}

export type UserKind = 'group' | 'policy' | 'access';
/** A password row of a policy-kind user. */
export interface UserRow {
  id: string;
  password: string;
}
export interface UserSubConfig {
  /** set = on (read only) */
  token?: string;
  /** entry name template ('' = the default) */
  name?: string;
  /** the LAN-address entries left out */
  no_lan?: boolean;
  /** on a save: on (a token made when none) or off (the token dropped, the rest kept) */
  enabled?: boolean;
}

export type SharedMemberState = 'synced' | 'pending' | 'error' | 'unreachable';
export interface SharedMember {
  name: string;
  node_id?: string;
  /** this node */
  self?: boolean;
  /** traffic counted on that node (bytes) */
  used: number;
  state: SharedMemberState;
  error?: string;
  synced_at?: string;
}
export interface SharedInfo {
  members: SharedMember[];
  total_used: number;
  /** start of the current traffic period (RFC 3339) */
  period_start?: string;
}

/** Password conflict info: username → proxy → list of conflicting usernames */
export type PasswordConflicts = Record<string, Record<string, string[]>>;

// ===== Sessions =====
export interface Session {
  key: string;
  username: string;
  remote_ip: string;
  /** A VPN client's public address (host:port); remote_ip is then its tunnel address. */
  peer?: string;
  protocol: string;
  connect_at: number;
  conn_count: number;
  tx_bytes: number;
  rx_bytes: number;
  /** Elapsed seconds since the session began. */
  duration: number;
}

// ===== Proxies =====
export interface ProxyConfig {
  id: string;
  protocol: string;
  listen: string;
  enabled: boolean;
  tls_cert?: string;
  exit_via?: string;
  exit_paths?: string[];
  exit_mode?: '' | 'quality' | 'aggregate';
  exit_quality?: QualityTuning;
  /** the exit node's interface ('eth0', 'eth0/<addr>'; '' = its own choice) */
  exit_iface?: string;
  /** a bare node name also takes its routes through one other node (absent = only a lone one) */
  exit_expand?: boolean;
  /** Policy set id; non-empty = the policy set is chosen instead of the exit group. */
  exit_policy?: string;
}

// ===== Shadowsocks =====
export interface SSConfig {
  listen: string;
  enabled: boolean;
  method: string;
  exit_via?: string;
  exit_paths?: string[];
  exit_mode?: string;
  /** Policy set id; non-empty = the policy set is chosen instead of the exit group. */
  exit_policy?: string;
}

// ===== Trojan =====
export interface TrojanConfig {
  listen: string;
  enabled: boolean;
  /** TLS certificate id; '' = the hy2 server's certificate. */
  cert_id: string;
  /** host:port for connections that fail authentication; '' = close them. */
  fallback: string;
}

// ===== L2TP =====
export interface L2TPConfig {
  capable?: boolean;
  host_network?: boolean;
  running?: boolean;
  connected?: number;
  listen: string;
  enabled: boolean;
  pool: string;
  psk: string;
  proxy_port?: number;
  mtu: number;
  exit_via?: string;
  exit_paths?: string[];
  exit_mode?: string;
  /** Policy set id; non-empty = the policy set is chosen instead of the exit group. */
  exit_policy?: string;
}

// ===== IKEv2 =====
export interface IKEv2Config {
  capable?: boolean;
  host_network?: boolean;
  running?: boolean;
  connected?: number;
  enabled: boolean;
  mode: 'mschapv2' | 'psk';
  pool: string;
  pool6?: string;
  cert_id: string;
  psk: string;
  local_id: string;
  remote_id: string;
  psk_user_mode?: boolean;
  default_exit: string;
  default_exit_mode?: string;
  default_exit_quality?: QualityTuning;
  default_exit_iface?: string;
  default_exit_expand?: boolean;
  default_exit_policy?: string;
  default_exit_paths?: string[];
  dns: string;
  proxy_port?: number;
  mtu: number;
  disable_ipv6?: boolean;
  compat_preset?: 'all' | 'modern' | 'windows' | 'apple' | 'custom';
  compat_devices?: ('android' | 'windows' | 'ios')[];
  ike_enc?: string[];
  ike_integ?: string[];
  ike_prf?: string[];
  ike_dh?: string[];
  esp_enc?: string[];
  esp_integ?: string[];
  esp_dh?: string[];
  allow_legacy?: boolean;
  esn?: boolean;
  mobike?: boolean;
  fragmentation?: boolean;
  dpd_interval_s?: number;
  ike_lifetime_s?: number;
  child_lifetime_s?: number;
}

// ===== OpenVPN =====
export interface OpenVPNConfig {
  running?: boolean;
  connected?: number;
  enabled: boolean;
  port: number;
  /** transport: udp (default), tcp, or both on one port */
  proto?: 'udp' | 'tcp' | 'both';
  pool: string;
  pool6?: string;
  cert_id: string;
  mtu: number;
  listen_ip?: string;
  dns?: string[];
  /** Control channel protection. */
  control?: '' | 'tls-crypt' | 'tls-auth';
  auth?: '' | 'SHA1' | 'SHA256';
  shape?: boolean;
  /** A static key exists (it is never returned). */
  has_key?: boolean;
  full_tunnel?: boolean;
  tunnel_ipv6?: boolean;
  routes?: string[];
  profile_extra?: string;
  /** Write only: replace the static key. */
  rotate_key?: boolean;
}

// ===== WireGuard =====
export interface WireGuardConfig {
  running?: boolean;
  connected?: number;
  enabled: boolean;
  listen_port: number;
  private_key: string;
  public_key?: string;
  address: string;
  address6?: string;
  dns?: string;
  mtu: number;
  peers: WireGuardPeer[];
  exit_via?: string;
  exit_paths?: string[];
  exit_mode?: string;
  /** Policy set id; non-empty = the policy set is chosen instead of the exit group. */
  exit_policy?: string;
}

export interface WireGuardPeer {
  name: string;
  public_key: string;
  private_key: string;
  allowed_ips: string;
  keepalive: number;
  exit_via?: string;
  exit_paths?: string[];
  exit_mode?: string;
  exit_quality?: QualityTuning;
  /** the exit node's interface ('eth0', 'eth0/<addr>'; '' = its own choice) */
  exit_iface?: string;
  /** a bare node name also takes its routes through one other node (absent = only a lone one) */
  exit_expand?: boolean;
  /** Policy set id; non-empty = the policy set is chosen instead of the exit group. */
  exit_policy?: string;
}

// ===== Rules =====

// ===== TLS =====
export interface CertInfo {
  id: string;
  name: string;
  subject: string;
  issuer: string;
  not_after: string;
  is_ca?: boolean;
  key_file?: string;
  cert_file?: string;
}

// ===== Settings =====
export interface UISettings {
  listen: string;
  base_path: string;
  dns: string;
  force_https: boolean;
  https_cert_id: string;
  session_timeout_h: number;
  /** ports remote access opens ("" = any free port) */
  remote_access_ports?: string;
  path_loss_grace_s?: number;
  // Nested-discovery hard limits — hot-reloadable on PUT.
  max_nested_depth: number;
  max_response_nodes: number;
  max_cache_entries: number;
  max_response_bytes: number;
  max_fetch_fan_out: number;
  // Off by default; when on, peer-relay-delivered admin requests skip the
  // local password / token check. Trust boundary becomes the relay handshake.
  relay_admin_passthrough: boolean;
  accept_punch?: boolean;
  /** rooms and reflection for access clients reaching this node through the mesh */
  derp?: boolean;
  punch_portmap?: boolean;
  punch_birthday?: boolean;
  accept_shared_users?: boolean;
  allow_local_dest?: boolean;
  block_local_ipv6?: boolean;
  portal_enabled?: boolean;
  portal_listen?: string;
  portal_domain?: string;
  portal_base_path?: string;
  portal_cert_id?: string;
  portal_login_title?: string;
  portal_login_message?: string;
  portal_brand_title?: string;
  portal_brand_logo?: string;
  portal_telegram_token?: string;
  portal_telegram_clear_token?: boolean;
  portal_telegram_chat_id?: string;
  portal_telegram_proxy?: string;
  portal_telegram_clear_proxy?: boolean;
  portal_telegram_bot_configured?: boolean;
  portal_telegram_proxy_configured?: boolean;
  // DNS resolver (relay-routed) — reroutes hy2scale's own internal name
  // lookups (rules-engine domain rules etc.) through a clean upstream
  // DNS reachable via the rule's own exit, so a polluted local
  // resolv.conf does not contaminate which IPs land in iptables.
  // Disabled by default; when off, hy2scale uses net.LookupHost (host's
  // resolv.conf). No "DNS exit pin" — each rule's DNS rides its own
  // exit. Wire path is just TCP/53 forwarded by the relay, so it works
  // against any hy2-compatible peer (vanilla hy2 server included).
  dns_resolver_enabled: boolean;
  // Upstream resolver list reuses the top-level `dns` field above —
  // no separate knob.
  dns_resolver_cache_ttl: number;         // seconds, default 300
  dns_resolver_negative_ttl: number;      // seconds, default 30
  dns_resolver_cache_size: number;        // entries, default 1024
  dns_resolver_query_timeout_ms: number;  // ms, default 3000
  public_ip?: PublicIPSettings;
  // Daily automatic update (PUT /settings/node).
  auto_update_enabled?: boolean;
  auto_update_time?: string;          // "HH:MM", 24h, node local time; default "04:00"
  auto_update_from_peers?: boolean;   // download failed: fetch from a node already on the new version
  // Read-only.
  auto_update_supported?: boolean;    // false: this node cannot update itself (no supervisor)
  auto_update_last?: AutoUpdateLast;
  /** The host links of this node carry ('' = the detected public address). */
  public_host?: string;
  public_host_detected?: string;
  /** LAN name (mDNS): on unless turned off; name '' = the node's name. */
  mdns_enabled?: boolean;
  mdns_name?: string;
  /** read-only: the label used, the name claimed and its state */
  mdns_label?: string;
  mdns_claimed?: string;
  mdns_state?: 'on' | 'probing' | 'off' | 'no_lan' | 'failed';
  /** Subscriptions (PUT /settings/web): refuse those other nodes pass on; also answer over plain http. */
  sub_no_relay?: boolean;
  sub_http?: boolean;
}

export interface PortalPackage {
  id: string;
  name: string;
  description?: string;
  traffic_bytes: number;
  traffic_unlimited?: boolean;
  duration_days: number;
  duration_unlimited?: boolean;
  bandwidth_mode?: 'inherit' | 'unlimited' | 'limited';
  rate_up?: number;
  rate_down?: number;
  price_minor: number;
  currency: string;
  active: boolean;
}

export interface PortalOrder {
  id: string;
  user_id: string;
  username: string;
  package_id: string;
  package_name: string;
  traffic_bytes: number;
  traffic_unlimited?: boolean;
  duration_days: number;
  duration_unlimited?: boolean;
  bandwidth_mode?: 'inherit' | 'unlimited' | 'limited';
  rate_up?: number;
  rate_down?: number;
  price_minor: number;
  currency: string;
  status: 'pending' | 'approved' | 'rejected';
  created_at: string;
  reviewed_at?: string;
}

export interface PortalGuide {
  title?: string;
  description?: string;
  instructions?: string;
  show_title?: boolean;
  show_description?: boolean;
  show_instructions?: boolean;
  connection_fields?: Record<string, PortalGuideFieldConfig>;
}

export interface PortalGuideFieldConfig {
  enabled: boolean;
  label?: string;
  value?: string;
}

export interface PortalAnnouncement {
  id: string;
  title: string;
  message: string;
  active: boolean;
  created_at: string;
}

/** The last automatic-update run. */
export interface AutoUpdateLast {
  at: string; // RFC3339
  result: 'updated' | 'up_to_date' | 'failed';
  version?: string;
  source?: string;
  error?: string;
}

// Public-IP detection (GET/PUT /settings/ui). Empty servers = built-in list.
export interface PublicIPSettings {
  method: 'public' | 'peer+public';
  interval: number; // seconds
  servers: string[];
}

// ===== Interfaces (GET /interfaces) =====
export type IfaceKind = 'physical' | 'system' | 'child';
export type IfaceFamilyKey = 'ipv4' | 'ipv6';
export interface IfaceAddr {
  prefix: string;
  source: 'dhcp' | 'static' | 'slaac' | 'system' | string;
  expires: number; // unix seconds; 0 = no expiry
}
export interface IfaceFamily {
  mode: 'off' | 'dhcp' | 'static' | 'slaac' | 'system' | string;
  state: 'off' | 'acquiring' | 'ok' | 'failed' | string;
  error: string;
  addrs: IfaceAddr[];
  gateway: string;
  dns: string[];
  hostname?: string;
  client_id?: string;
}
export interface IfacePublic {
  ip: string;
  ok: boolean;
  error: string;
  checked: number;
  direct: boolean;
}
export interface IfaceUsable {
  ok: boolean;
  reason: '' | 'family_off' | 'no_address' | 'no_route' | 'down' | string;
}
export interface IfaceEntry {
  name: string;
  kind: IfaceKind;
  parent: string;
  container?: boolean;
  /** Link type: ethernet, wlan, bridge, veth, vlan, tun, … (system interfaces). */
  type?: string;
  /** UniFi OS: the interface's role in the gateway's own network. */
  role?: 'wan' | 'lan';
  up: boolean;
  mac: string;
  mtu: number;
  wireless: boolean;
  can_have_children: boolean;
  // child only
  mode?: 'builtin' | 'system';
  enabled?: boolean;
  vlan?: { enabled: boolean; id: number };
  error?: string;
  ipv4: IfaceFamily;
  ipv6: IfaceFamily;
  public: { ipv4: IfacePublic | null; ipv6: IfacePublic | null };
  egress_usable: { ipv4: IfaceUsable; ipv6: IfaceUsable };
  rx_bytes: number;
  tx_bytes: number;
}
export interface Egress { ipv4: string; ipv6: string }
export interface InterfacesResponse {
  capability: { children: boolean; reason: string };
  egress: Egress;
  interfaces: IfaceEntry[];
  /** Interface punched connections to this node use ('' = default route). */
  punch?: string;
  /** This node accepts punched connections. */
  punch_enabled?: boolean;
  /** Interfaces offered to other nodes as their exit interface. */
  peer_egress?: string[];
}
// Body of POST /interfaces and PUT /interfaces/{name}.
export interface ChildIfaceBody {
  name: string;
  parent: string;
  mode: 'builtin' | 'system';
  mac: string;
  vlan: { enabled: boolean; id: number };
  mtu: number;
  enabled: boolean;
  ipv4: { mode: 'off' | 'dhcp' | 'static'; addrs: string[]; gateway: string; dns: string[]; hostname: string; client_id: string };
  ipv6: { mode: 'off' | 'slaac' | 'static'; addrs: string[]; gateway: string; dns: string[] };
}
export type IfaceReference =
  | { type: 'egress'; family: IfaceFamilyKey }
  | { type: 'punch' }
  | { type: 'node_address'; node: string; address: string }
  | { type: string; [k: string]: any };

// ===== Online Update =====
// Mirrors the upgradeJobSnapshot served by /api/upgrade/{status,events}.
// Singleton on the server, so two browser sessions on the same node see
// identical progress without triggering duplicate downloads.
export interface UpgradeStatus {
  state: 'idle' | 'checking' | 'downloading' | 'ready' | 'applying' | 'error';
  current: string;
  latest: string;
  asset: string;
  download_url: string;
  progress: number; // 0–100
  bytes_done: number;
  bytes_total: number;
  error?: string;
}

export interface UpgradeCheckResult {
  current: string;
  latest: string;
  asset: string;
  download_url: string;
  size: number;
  update_available: boolean;
}

export interface PortConflict {
  port: number;
  proto: string;
  desc: string;
}

// ===== Live quality / aggregate sessions =====
export interface LivePath {
  carrier: string;
  path: string;
  /** connections up per hop ([0]: this node to the first node); absent: one each */
  hops?: number[];
  /** address slot (-1: the path has one carrier) */
  slot: number;
  /** unknown good slow bad; '' = not probed */
  health: string;
  cur_ms?: number;
  base_ms?: number;
  /** bytes/s */
  rate: number;
  conns: number;
  standby: number;
  backoff: number;
  /** bytes over the last 24 hours */
  usage: number;
  /** aggregate: the lowest-latency path (light connections' path) */
  interactive?: boolean;
}

export interface LiveGroup {
  set?: string;
  policy?: string;
  policy_name?: string;
  rule?: string;
  rule_name?: string;
  mode: 'quality' | 'aggregate';
  exit: string;
  conns: number;
  rate: number;
  /** bytes over the last 24 hours */
  usage: number;
  /** aggregate: connections moved to bulk paths */
  bulk?: number;
  paths: LivePath[];
}
