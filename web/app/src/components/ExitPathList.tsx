import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Autocomplete, FormGroup, Select, SortableList } from '@hy2scale/ui';
import { useExitPaths } from '@/hooks/useExitPaths';
import { useNodeStore } from '@/store/node';
import type { TopologyNode } from '@/api';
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
      onChange({ paths, mode: m, quality: value.quality, iface: commonExit(paths) ? value.iface : undefined });
    }
  }, [items, mode, onChange, value.quality, value.iface]);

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

  const removePath = useCallback((id: number) => {
    setItems((prev) => {
      const next = prev.filter((it) => it.id !== id);
      const rest = next.filter((it) => it.value);
      const keep = rest.length > 1 || (rest.length === 1 && pathHasMultiConn(topology, rest[0].value, selfId));
      pendingModeOverrideRef.current = keep ? mode : '';
      return next;
    });
  }, [mode, topology, selfId]);

  const handleReorder = useCallback((newItems: PathItem[]) => {
    setItems(newItems);
  }, []);

  const setMode = useCallback((m: '' | 'quality' | 'aggregate') => {
    onChange({ paths: items.map((it) => it.value), mode: m, quality: value.quality, iface: value.iface });
  }, [items, onChange, value.quality, value.iface]);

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
  const singleMultiConn = filledItems.length === 1 && pathHasMultiConn(topology, filledItems[0].value, selfId);
  const singleOnly = !hasMultiple && !singleMultiConn;

  // One bare node entered and the topology knows more routes to it (the
  // routes the topology's path panel steps through): offer them all.
  const completion = (() => {
    if (filledItems.length !== 1 || !selfId) return null;
    const name = filledItems[0].value.trim();
    if (!name || name.includes('/') || name === selfId || name === selfName) return null;
    const routes = findPaths(topology, name, selfId, selfName).map((r) => r.segs.join('/'));
    const all = Array.from(new Set(routes));
    return all.length > 1 || (all.length === 1 && all[0] !== name) ? all : null;
  })();
  const completePaths = () => {
    if (!completion) return;
    pendingModeOverrideRef.current = completion.length > 1 ? (mode || 'quality') : mode;
    setItems(toItems(completion));
  };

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
        {completion && (
          <button type="button" className="exit-mode-fill" onClick={completePaths} data-testid="exit-complete-paths"
            title={t('exit.completePathsHint', { count: completion.length })}>
            {t('exit.completePaths')}
          </button>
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
        renderItem={(item) => (
          <Autocomplete
            options={exitPaths}
            value={item.value}
            onChange={(val) => updateItem(item.id, val)}
            placeholder={placeholder ?? t('users.exitViaHint')}
          />
        )}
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

/** The settings kept for a mode: quality and aggregate only; interactive_share only for aggregate. */
function tuningFor(mode: ExitPathValue['mode'], q?: QualityTuning): QualityTuning | undefined {
  if (!q || (mode !== 'quality' && mode !== 'aggregate')) return undefined;
  if (mode === 'aggregate' || q.interactive_share === undefined) return q;
  const { interactive_share: _drop, ...rest } = q;
  return Object.keys(rest).length ? rest : undefined;
}

/** Extract exit_via (first path) and exit_paths/exit_mode for API */
export function exitPathToApi(val: ExitPathValue) {
  const filtered = val.paths.filter(Boolean);
  return {
    exit_via: filtered[0] || '',
    exit_paths: filtered.length > 1 ? filtered : undefined,
    exit_mode: val.mode || undefined,
    exit_quality: tuningFor(val.mode, val.quality),
    exit_iface: commonExit(val.paths) ? val.iface || '' : '',
  };
}

/** Parse API response into ExitPathValue */
export function apiToExitPath(exitVia?: string, exitPaths?: string[], exitMode?: string, quality?: QualityTuning, iface?: string): ExitPathValue {
  const paths = exitPaths && exitPaths.length > 0 ? exitPaths : (exitVia ? [exitVia] : ['']);
  return { paths, mode: (exitMode as ExitPathValue['mode']) || '', quality, iface: iface || undefined };
}
