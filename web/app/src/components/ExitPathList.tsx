import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Autocomplete, FormGroup, IconButton, IconStar, Select, SortableList } from '@hy2scale/ui';
import { useExitPaths } from '@/hooks/useExitPaths';
import { useNodeStore } from '@/store/node';
import { getPathStatusOf, type PathStatus, type TopologyNode } from '@/api';
import { findPaths } from '@/components/topo/graphModel';
import type { QualityTuning } from '@/api/types';
import { QualityTuningFields } from '@/components/QualityTuningFields';
import { ifaceTreeOptions, type IfaceNode } from '@/components/ifaceOptions';

export interface ExitPathValue {
  paths: string[];
  mode: '' | 'quality' | 'aggregate';
  /** quality mode's own settings (absent = automatic) */
  quality?: QualityTuning;
  /** the exit node's interface ("eth0", "eth0/<addr>"; absent = its own choice) */
  iface?: string;
  /** a bare node name also takes its routes through one other node (absent = only a lone one) */
  expand?: boolean;
}

interface ExitPathListProps {
  value: ExitPathValue;
  onChange: (val: ExitPathValue) => void;
  label?: string;
  /** Row placeholder (default: the user form's hint, empty = direct). */
  placeholder?: string;
  /** Paths offered first (e.g. recently tested ones). */
  recent?: string[];
  /** Offer quality mode's own settings and the exit interface (default true). */
  tuning?: boolean;
}

interface PathItem {
  id: number;
  value: string;
}

let nextId = 1;
function toItems(paths: string[]): PathItem[] {
  return paths.map((v) => ({ id: nextId++, value: v }));
}

/**
 * Some hop of `path` is reached over several connections (a node with
 * several addresses): one path then still offers several routes, so
 * quality / aggregate apply to it.
 */
export function pathHasMultiConn(topology: TopologyNode[], path: string, selfId?: string): boolean {
  const self = topology.find((n) => n.is_self);
  let segs = path.split('/').filter(Boolean);
  if (segs.length > 1 && (segs[0] === selfId || (self && segs[0] === self.name))) segs = segs.slice(1);
  let level: TopologyNode[] = [...(self?.children || []), ...topology.filter((n) => !n.is_self)];
  for (let i = 0; i < segs.length; i++) {
    const node = level.find((n) => n.name === segs[i]);
    if (!node) return false;
    if ((node.conns ?? 0) > 1 || (i === 0 && (node.addrs?.length ?? 0) > 1)) return true;
    level = node.children || [];
  }
  return false;
}

/** The node a path ends at, from the topology (as pathHasMultiConn walks it). */
function pathEnd(topology: TopologyNode[], path: string, selfId?: string): TopologyNode | undefined {
  const self = topology.find((n) => n.is_self);
  let segs = path.split('/').filter(Boolean);
  if (segs.length > 1 && (segs[0] === selfId || (self && segs[0] === self.name))) segs = segs.slice(1);
  let level: TopologyNode[] = [...(self?.children || []), ...topology.filter((n) => !n.is_self)];
  let node: TopologyNode | undefined;
  for (const s of segs) {
    node = level.find((n) => n.name === s);
    if (!node) return undefined;
    level = node.children || [];
  }
  return node;
}

interface ExitIface { name: string; parent?: string; up: boolean; addrs?: string[] }

/** Routes from self to the node `name` (self prefix stripped), at most `maxHops` hops. */
function routesTo(topology: TopologyNode[], name: string, selfId: string, selfName?: string, maxHops = 0) {
  const seen = new Set<string>();
  const out: { path: string; offline: boolean }[] = [];
  for (const r of findPaths(topology, name, selfId, selfName)) {
    const segs = r.segs[0] === selfId || r.segs[0] === selfName ? r.segs.slice(1) : r.segs;
    if (!segs.length || (maxHops && segs.length > maxHops)) continue;
    const path = segs.join('/');
    if (!seen.has(path)) {
      seen.add(path);
      out.push({ path, offline: r.offline });
    }
  }
  return out;
}

/** Why a path may not be usable: an i18n key and the node it names. */
export interface PathIssue { key: string; node: string }

/**
 * The issue of `path` from its backend status (the rules routing applies:
 * a loop, nesting off on the previous hop, disabled, unreachable). `direct`:
 * a bare node name stands for the direct connection only (All routes off).
 */
export function pathIssue(st: PathStatus | undefined, path: string, topology: TopologyNode[],
  selfId: string | undefined, selfName: string | undefined, direct: boolean): PathIssue | null {
  if (!st) return null;
  const segs = path.split('/').filter(Boolean);
  if (!st.ok) {
    const node = st.reason === 'nested' ? segs[st.hop - 1] : segs[st.hop];
    return { key: `exit.issue.${st.reason || 'offline'}`, node: node ?? path };
  }
  const own = segs.length > 1 && (segs[0] === selfId || segs[0] === selfName) ? segs.slice(1) : segs;
  if (direct && own.length === 1 && topology.length) {
    const self = topology.find((n) => n.is_self);
    const top = [...(self?.children || []), ...topology.filter((n) => !n.is_self)];
    if (!top.some((n) => n.name === own[0])) return { key: 'exit.issue.notDirect', node: own[0] };
  }
  return null;
}

/** Some filled path is a bare node name (no "/"). */
function hasBare(paths: string[]): boolean {
  return paths.some((p) => p.trim() && !p.includes('/'));
}

/** Every filled path ends at the same node: its name ('' = not so). */
export function commonExit(paths: string[]): string {
  const ends = new Set(paths.filter(Boolean).map((p) => p.split('/').filter(Boolean).pop() || ''));
  return ends.size === 1 ? [...ends][0] : '';
}

export function ExitPathList({ value, onChange, label, placeholder, recent, tuning = true }: ExitPathListProps) {
  const { t } = useTranslation();
  // Several lists can share a form (policy rules): one radio group each.
  const radioName = `exitMode-${useId()}`;
  const { exitPaths: topoPaths } = useExitPaths();
  const exitPaths = useMemo(() => (recent?.length ? Array.from(new Set([...recent, ...topoPaths])) : topoPaths), [recent, topoPaths]);

  // Items are the per-row form state. The earlier assumption — that
  // the consuming Modal unmounts on close, giving a fresh mount with
  // the right initial value — was wrong: the Modal stays mounted and
  // toggles open=false, so this component's items would persist across
  // user switches in UserModal (and rule switches in RulesPage). The
  // sync-from-value effect below resyncs items whenever the parent
  // hands us a different value than the one we last emitted — which
  // is exactly the "operator opened a different row" case.
  const [items, setItems] = useState<PathItem[]>(() => toItems(value.paths.length > 0 ? value.paths : ['']));
  // addPath/removePath need to drive mode transitions alongside items.
  // Stash the desired mode here and let the post-commit effect apply it.
  const pendingModeOverrideRef = useRef<ExitPathValue['mode'] | null>(null);
  const lastEmittedRef = useRef<string>(JSON.stringify({
    paths: value.paths.length > 0 ? value.paths : [''],
    mode: value.mode,
  }));
  // Items being applied from a new parent value. Until they are committed
  // the emit effect must not run on the old items: a new value usually
  // changes `mode` in the same commit, and emitting old items with it (e.g.
  // the empty row a dialog starts with) reset a quality/aggregate user's
  // mode to direct when the edit dialog opened.
  const syncingRef = useRef<PathItem[] | null>(null);
  // How an unset `expand` reads (the rule before the setting: only a lone
  // bare node expands), fixed from the value the list was opened with so
  // that adding a path does not flip it.
  const loneRef = useRef(value.paths.filter(Boolean).length <= 1);

  const mode = value.mode;

  // External-value sync: if `value` differs from what we last emitted,
  // the parent assigned a new value (e.g. UserModal swapped editing
  // target). Pull it into items so the rendered rows reflect the new
  // user. lastEmittedRef is updated here too so the emit-effect that
  // fires immediately after setItems sees a matching signature and
  // short-circuits — no echo back to the parent, no loop.
  useEffect(() => {
    const incomingPaths = value.paths.length > 0 ? value.paths : [''];
    const incomingSig = JSON.stringify({ paths: incomingPaths, mode: value.mode });
    if (incomingSig !== lastEmittedRef.current) {
      lastEmittedRef.current = incomingSig;
      loneRef.current = incomingPaths.filter(Boolean).length <= 1;
      const next = toItems(incomingPaths);
      syncingRef.current = next;
      setItems(next);
    }
  }, [value]);

  // Emit AFTER commit, never inside a setItems updater. Mirrors the TargetList
  // fix — calling parent setState from inside an updater races with concurrent
  // re-renders (zustand topology polls) and forces remounts that drop focus.
  useEffect(() => {
    if (syncingRef.current) {
      if (items !== syncingRef.current) return; // parent value not applied yet
      syncingRef.current = null;
      return; // items now mirror the parent's value: nothing to emit
    }
    const paths = items.map((it) => it.value);
    const override = pendingModeOverrideRef.current;
    pendingModeOverrideRef.current = null;
    let m: ExitPathValue['mode'] = override !== null ? override : mode;
    const filled = paths.filter(Boolean);
    if (m && filled.length <= 1 && filled.length === 0) m = '';
    if (m === 'aggregate' && filled.length > 1) {
      const targets = new Set(filled.map((p) => p.split('/').pop()));
      if (targets.size > 1) m = 'quality';
    }
    const sig = JSON.stringify({ paths, mode: m });
    if (sig !== lastEmittedRef.current) {
      lastEmittedRef.current = sig;
      onChange({ paths, mode: m, quality: value.quality, iface: commonExit(paths) ? value.iface : undefined, expand: value.expand ?? (m && hasBare(paths) ? loneRef.current : undefined) });
    }
  }, [items, mode, onChange, value.quality, value.iface, value.expand]);

  const updateItem = useCallback((id: number, val: string) => {
    setItems((prev) => prev.map((it) => it.id === id ? { ...it, value: val } : it));
  }, []);

  const addPath = useCallback(() => {
    setItems((prev) => {
      pendingModeOverrideRef.current = prev.length === 0 ? '' : (mode || 'quality');
      return [...prev, { id: nextId++, value: '' }];
    });
  }, [mode]);

  const topology = useNodeStore((s) => s.topology);
  const selfId = useNodeStore((s) => s.node?.node_id);
  const selfName = useNodeStore((s) => s.node?.name);

  // one path that still offers several routes: a hop over several
  // connections, or a bare node name with more routes to it
  const offersMany = useCallback((path: string) => {
    if (pathHasMultiConn(topology, path, selfId)) return true;
    const p = path.trim();
    return !!selfId && !!p && !p.includes('/') && routesTo(topology, p, selfId, selfName, 2).length > 1;
  }, [topology, selfId, selfName]);

  const removePath = useCallback((id: number) => {
    setItems((prev) => {
      const next = prev.filter((it) => it.id !== id);
      const rest = next.filter((it) => it.value);
      const keep = rest.length > 1 || (rest.length === 1 && offersMany(rest[0].value));
      pendingModeOverrideRef.current = keep ? mode : '';
      return next;
    });
  }, [mode, offersMany]);

  const handleReorder = useCallback((newItems: PathItem[]) => {
    setItems(newItems);
  }, []);

  // the preferred group (exit_quality.preferred): used first in list order,
  // the others only when none of them is usable
  const preferred = value.quality?.preferred ?? [];
  const togglePreferred = (path: string) => {
    const next = preferred.includes(path) ? preferred.filter((p) => p !== path) : [...preferred, path];
    const q = { ...(value.quality || {}), preferred: next.length ? next : undefined };
    if (!next.length) delete q.preferred;
    onChange({ paths: items.map((it) => it.value), mode, quality: Object.keys(q).length ? q : undefined, iface: value.iface, expand: value.expand });
  };

  const setMode = useCallback((m: '' | 'quality' | 'aggregate') => {
    const paths = items.map((it) => it.value);
    onChange({ paths, mode: m, quality: value.quality, iface: value.iface, expand: value.expand ?? (m && hasBare(paths) ? loneRef.current : undefined) });
  }, [items, onChange, value.quality, value.iface, value.expand]);

  const filledItems = items.filter((it) => it.value);
  // every path ends at one node: the interface of that node it leaves
  // through (what that node offers; an older node offers no choice)
  const exitName = commonExit(items.map((it) => it.value));
  const exitNode = exitName ? pathEnd(topology, filledItems[0].value, selfId) : undefined;
  const exitIfaces = (exitNode?.attrs as Record<string, unknown> | undefined)?.exit_ifaces as ExitIface[] | undefined;
  const ifaceOpts = useMemo(() => {
    const list = exitIfaces || [];
    const node = (f: ExitIface): IfaceNode => ({
      name: f.name, addrs: f.addrs || [],
      children: list.filter((c) => c.parent === f.name).map(node),
    });
    const roots = list.filter((f) => !f.parent || !list.some((p) => p.name === f.parent));
    const opts = ifaceTreeOptions(roots.map(node), t('exit.ifaceAuto'), value.iface || '');
    const down = new Set(list.filter((f) => !f.up).map((f) => f.name));
    return opts.map((o) => (down.has(o.value) ? { ...o, detail: t('exit.ifaceDown') } : o));
  }, [exitIfaces, value.iface, t]);
  const hasMultiple = filledItems.length > 1;
  // one path whose route has several connections somewhere still offers
  // quality / aggregate
  const singleMultiConn = filledItems.length === 1 && offersMany(filledItems[0].value);
  const singleOnly = !hasMultiple && !singleMultiConn;

  // Every path ends at one node and the topology knows more routes to it,
  // direct or through one other node (what a bare name expands to): offer
  // to add the missing ones.
  const completion = (() => {
    if (!exitName || !selfId || exitName === selfId || exitName === selfName) return null;
    const have = new Set(filledItems.map((it) => {
      const segs = it.value.trim().split('/').filter(Boolean);
      return (segs.length > 1 && (segs[0] === selfId || segs[0] === selfName) ? segs.slice(1) : segs).join('/');
    }));
    const missing = routesTo(topology, exitName, selfId, selfName, 2).map((r) => r.path).filter((p) => !have.has(p));
    return missing.length ? missing : null;
  })();
  const completePaths = () => {
    if (!completion) return;
    const kept = items.filter((it) => it.value.trim());
    pendingModeOverrideRef.current = kept.length + completion.length > 1 ? (mode || 'quality') : mode;
    setItems([...kept, ...toItems(completion)]);
  };
  // a bare node name in quality / aggregate: whether it takes its routes
  // through one other node too
  const showExpand = tuning && !!mode && hasBare(filledItems.map((it) => it.value));
  const expand = value.expand ?? loneRef.current;
  const setExpand = (on: boolean) =>
    onChange({ paths: items.map((it) => it.value), mode, quality: value.quality, iface: value.iface, expand: on });
  const bareDirect = !!mode && tuning && !expand;
  // the backend's status of the filled paths (the rules routing applies),
  // refreshed as they change and with the topology
  const [statuses, setStatuses] = useState<Map<string, PathStatus>>(new Map());
  const statusKey = Array.from(new Set(filledItems.map((it) => it.value.trim()).filter(Boolean))).join('\n');
  useEffect(() => {
    if (!statusKey) return;
    let live = true;
    const tm = setTimeout(() => {
      getPathStatusOf(statusKey.split('\n'))
        .then((list) => { if (live) setStatuses(new Map(list.map((p) => [p.path, p]))); })
        .catch(() => { /* keep the last answer */ });
    }, 300);
    return () => { live = false; clearTimeout(tm); };
  }, [statusKey, topology]);

  // Aggregate requires all paths to reach the same final exit node
  let aggregateDisabled = singleOnly;
  if (hasMultiple && !aggregateDisabled) {
    const targets = new Set(filledItems.map((it) => it.value.split('/').pop()));
    if (targets.size > 1) aggregateDisabled = true;
  }

  return (
    <FormGroup label={label ?? t('users.exitVia')}>
      {/* Mode selection */}
      <div className="exit-mode-options">
        <label className="exit-mode-opt">
          <input type="radio" name={radioName} checked={mode === '' || !mode} onChange={() => setMode('')} disabled={hasMultiple} />
          {t('exit.modeNone')}
        </label>
        <label className="exit-mode-opt">
          <input type="radio" name={radioName} checked={mode === 'quality'} onChange={() => setMode('quality')} disabled={singleOnly} />
          {t('exit.modeStability')}
        </label>
        <label className="exit-mode-opt">
          <input type="radio" name={radioName} checked={mode === 'aggregate'} onChange={() => setMode('aggregate')} disabled={aggregateDisabled} />
          {t('exit.modeSpeed')}
        </label>
        {(completion || showExpand) && (
          <span className="exit-mode-tools">
            {showExpand && (
              <label className="exit-expand" title={t('exit.expandHint')}>
                <input type="checkbox" checked={expand} onChange={(e) => setExpand(e.target.checked)} data-testid="exit-expand" />
                {t('exit.expand')}
              </label>
            )}
            {completion && (
              <button type="button" className="exit-mode-fill" onClick={completePaths} data-testid="exit-complete-paths"
                title={t('exit.completePathsHint', { count: completion.length })}>
                {t('exit.completePaths')}
              </button>
            )}
          </span>
        )}
      </div>

      {/* Path inputs. The radios' name starts with "exitMode" (UI regression
          driver) and is unique per list: a shared name would make the browser
          keep only one of them checked across all lists in a form. */}
      <SortableList
        items={items}
        onReorder={handleReorder}
        removeLabel={t('app.delete')}
        onRemove={(item) => removePath(item.id)}
        addLabel={t('exit.addPath')}
        onAdd={addPath}
        renderItem={(item) => {
          const p = item.value.trim();
          const issue = p ? pathIssue(statuses.get(p), p, topology, selfId, selfName, bareDirect) : null;
          const note = issue ? t(issue.key, { node: issue.node }) : '';
          const isPreferred = !!p && preferred.includes(p);
          return (
            <div className={issue ? 'exit-path-row warn' : 'exit-path-row'} title={note || undefined} data-testid={issue ? 'exit-path-warn' : undefined}>
              <Autocomplete
                options={exitPaths}
                value={item.value}
                onChange={(val) => updateItem(item.id, val)}
                placeholder={placeholder ?? t('users.exitViaHint')}
              />
              {tuning && !!mode && filledItems.length > 1 && p && (
                <IconButton icon={IconStar} variant="subtle" label={t('exit.preferred')} active={isPreferred}
                  className={isPreferred ? 'exit-pref on' : 'exit-pref'} aria-pressed={isPreferred}
                  data-testid="exit-preferred" onClick={() => togglePreferred(p)} />
              )}
            </div>
          );
        }}
      />
      {tuning && exitName && exitName !== selfId && exitName !== selfName && (
        <div className="exit-iface" data-testid="exit-iface">
          <span className="exit-iface-label">{t('exit.iface')}</span>
          <Select value={value.iface || ''} disabled={!exitIfaces?.length && !value.iface}
            options={ifaceOpts}
            onChange={(e) => onChange({ paths: items.map((it) => it.value), mode, quality: value.quality, iface: e.target.value || undefined })} />
          {!exitIfaces && <span className="exit-iface-note">{t('exit.ifaceOld')}</span>}
          {exitIfaces && !exitIfaces.length && <span className="exit-iface-note">{t('exit.ifaceNone')}</span>}
        </div>
      )}
      {tuning && (mode === 'quality' || mode === 'aggregate') && (
        <QualityTuningFields value={value.quality} mode={mode}
          onChange={(q) => onChange({ paths: items.map((it) => it.value), mode, quality: q, iface: value.iface })} />
      )}
    </FormGroup>
  );
}

/** The settings kept for a mode: quality and aggregate only; interactive_share and far_after_s only for aggregate. */
function tuningFor(mode: ExitPathValue['mode'], q?: QualityTuning, paths: string[] = []): QualityTuning | undefined {
  if (!q || (mode !== 'quality' && mode !== 'aggregate')) return undefined;
  if (q.preferred) {
    const kept = q.preferred.filter((p) => paths.includes(p));
    q = { ...q, preferred: kept.length ? kept : undefined };
    if (!kept.length) delete q.preferred;
    if (!Object.keys(q).length) return undefined;
  }
  if (mode === 'aggregate' || (q.interactive_share === undefined && q.far_after_s === undefined)) return q;
  const { interactive_share: _drop, far_after_s: _drop2, ...rest } = q;
  return Object.keys(rest).length ? rest : undefined;
}

/** Extract exit_via (first path) and exit_paths/exit_mode for API */
export function exitPathToApi(val: ExitPathValue) {
  const filtered = val.paths.filter(Boolean);
  return {
    exit_via: filtered[0] || '',
    exit_paths: filtered.length > 1 ? filtered : undefined,
    exit_mode: val.mode || undefined,
    exit_quality: tuningFor(val.mode, val.quality, filtered),
    exit_iface: commonExit(val.paths) ? val.iface || '' : '',
    exit_expand: val.mode && hasBare(filtered) ? val.expand : undefined,
  };
}

/** Parse API response into ExitPathValue */
export function apiToExitPath(exitVia?: string, exitPaths?: string[], exitMode?: string, quality?: QualityTuning, iface?: string, expand?: boolean): ExitPathValue {
  const paths = exitPaths && exitPaths.length > 0 ? exitPaths : (exitVia ? [exitVia] : ['']);
  return { paths, mode: (exitMode as ExitPathValue['mode']) || '', quality, iface: iface || undefined, expand: expand ?? undefined };
}
