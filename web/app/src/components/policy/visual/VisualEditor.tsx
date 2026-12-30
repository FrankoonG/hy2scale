// Visual view of one set (lazy chunk, React Flow): the set's rules as a
// top-down decision chain, the selected node edited in a side panel that
// reuses the flow view's condition and end editors. Edits go straight to
// the set editor's rules / default, as the flow view's do.
import { useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  ReactFlow, ReactFlowProvider, Background, BackgroundVariant, useReactFlow, applyNodeChanges,
  type NodeChange, type NodeMouseHandler,
} from '@xyflow/react';
import '@xyflow/react/dist/base.css';
import '@/styles/policy-visual.css';
import {
  Button, FormGroup, Input, Toggle,
  IconArrowDown, IconArrowUp, IconPlus, IconScan, IconTrash, IconX, IconZoomIn, IconZoomOut,
} from '@hy2scale/ui';
import type { Action, End, Rule } from '@/api/policy';
import { useTheme } from '@/theme';
import CondEditor from '../CondEditor';
import TerminalEditor from '../TerminalEditor';
import { MAX_FLOW_DEPTH, type FlowCtx } from '../FlowEditor';
import { builtinDefault, newId, ruleLabel } from '../shared';
import {
  build, flowAt, insertRule, moveRule, removeRule, ruleAtPath, ruleNode, setDefault, setThen, updateRule,
  type Body, type GNode, type Path,
} from './model';
import { autoLayout } from './layout';
import { GraphCtx, nodeTypes, type NodeCtx } from './nodes';

export interface VisualEditorProps {
  rules: Rule[];
  onRules: (rs: Rule[]) => void;
  def: End | undefined;
  onDef: (d: End | undefined) => void;
  ctx: FlowCtx;
  /** the set's name (entry node) */
  name: string;
  /** set id → name, for references */
  names: Map<string, string>;
}

const FIT = { padding: 0.12, maxZoom: 1 };

export default function VisualEditor(props: VisualEditorProps) {
  return <ReactFlowProvider><Canvas {...props} /></ReactFlowProvider>;
}

function Canvas({ rules, onRules, def, onDef, ctx, name, names }: VisualEditorProps) {
  const { t } = useTranslation();
  const { theme } = useTheme();
  const rf = useReactFlow();
  const [sel, setSel] = useState<string | null>(null);
  const body: Body = useMemo(() => ({ rules, def }), [rules, def]);

  const commit = (b: Body) => {
    if (b.rules !== rules) onRules(b.rules);
    if (b.def !== def) onDef(b.def);
  };

  const graph = useMemo(() => {
    const g = build(body, ctx.kind, name);
    const pos = autoLayout(g.nodes, g.edges);
    return { nodes: g.nodes.map((n) => ({ ...n, position: pos.get(n.id) ?? n.position })), edges: g.edges };
  }, [body, ctx.kind, name]);

  // React Flow measures nodes once; measurements carry over rebuilds
  const [nodes, setNodes] = useState<GNode[]>(graph.nodes);
  useEffect(() => {
    setNodes((prev) => {
      const old = new Map(prev.map((n) => [n.id, n]));
      return graph.nodes.map((n) => {
        const o = old.get(n.id);
        return { ...n, selected: n.id === sel, ...(o?.measured && o.type === n.type ? { measured: o.measured } : {}) };
      });
    });
  }, [graph, sel]);
  const onNodesChange = useCallback((ch: NodeChange<GNode>[]) => {
    const dims = ch.filter((c) => c.type === 'dimensions');
    if (dims.length) setNodes((ns) => applyNodeChanges(dims, ns));
  }, []);

  const edges = useMemo(() => graph.edges.map((e) => (sel && (e.source === sel || e.target === sel)
    ? { ...e, className: `${e.className} is-hl` } : e)), [graph.edges, sel]);

  const nodeCtx: NodeCtx = useMemo(() => ({
    cond: new Map([...names, ...ctx.cond.conditions.map((c) => [c.id, c.name] as const)]),
    policies: new Map([...names, ...ctx.policies.map((p) => [p.id, p.name] as const)]),
    users: new Map(ctx.cond.users.map((u) => [u.id, u.name] as const)),
  }), [names, ctx.cond, ctx.policies]);

  const selNode = nodes.find((n) => n.id === sel);
  const d = selNode?.data;
  // the rule the selection belongs to (a rule, its end or its hand-over)
  const selRule: Path | null = d?.kind === 'rule' ? d.path
    : (d?.kind === 'end' && d.role === 'then') || (d?.kind === 'ref' && d.path) ? d.path ?? null : null;

  const newRule = (): Rule => ({
    id: newId(), enabled: true,
    then: ctx.kind === 'policy' ? { type: 'exit', paths: [''], mode: '' } : { type: 'result', result: true },
  });
  const addRule = () => {
    // after the selected rule; at the end of a selected otherwise's flow; else last
    let flow: Path = [];
    let at = rules.length;
    if (selRule) { flow = selRule.slice(0, -1); at = selRule[selRule.length - 1] + 1; }
    else if (d?.kind === 'end' && d.role === 'default') { flow = d.path; at = flowAt(body, flow)?.rules.length ?? 0; }
    commit(insertRule(body, flow, at, newRule()));
    setSel(ruleNode([...flow, at]));
  };
  const move = (delta: number) => {
    if (!selRule) return;
    const m = moveRule(body, selRule, delta);
    if (!m) return;
    commit(m.body);
    setSel(ruleNode(m.path));
  };
  const remove = () => {
    if (!selRule) return;
    commit(removeRule(body, selRule));
    setSel(null);
  };
  const flowLen = selRule ? flowAt(body, selRule.slice(0, -1))?.rules.length ?? 0 : 0;
  const selIdx = selRule ? selRule[selRule.length - 1] : -1;

  const onNodeClick: NodeMouseHandler<GNode> = useCallback((_e, n) => setSel(n.id === 'entry' ? null : n.id), []);

  // as tall as the window leaves
  const wrap = useRef<HTMLDivElement>(null);
  const [height, setHeight] = useState<number | undefined>(undefined);
  useLayoutEffect(() => {
    const fit = () => {
      const el = wrap.current;
      if (!el) return;
      setHeight(Math.max(420, Math.floor(window.innerHeight - el.getBoundingClientRect().top - 40)));
    };
    fit();
    window.addEventListener('resize', fit);
    return () => window.removeEventListener('resize', fit);
  }, []);

  // the canvas changes with its room (the inspector, the directory): keep the set in view
  // until the user moves the view themselves
  const moved = useRef(false);
  useEffect(() => {
    const el = wrap.current?.querySelector('.pvis-canvas') as HTMLElement | null;
    if (!el) return;
    let timer = 0;
    let width = el.clientWidth;
    const ro = new ResizeObserver(() => {
      if (Math.abs(el.clientWidth - width) < 2) return;
      width = el.clientWidth;
      if (moved.current) return;
      window.clearTimeout(timer);
      timer = window.setTimeout(() => rf.fitView({ ...FIT, duration: 200 }), 60);
    });
    ro.observe(el);
    return () => { ro.disconnect(); window.clearTimeout(timer); };
  }, [rf]);

  // trackpad and touch as on the network canvas: two-finger scroll pans,
  // pinch (ctrl + wheel, or Safari's gesture events) zooms at the pointer,
  // a mouse wheel's notches zoom; touch drag and pinch are React Flow's own
  useEffect(() => {
    const el = wrap.current?.querySelector('.pvis-canvas') as HTMLElement | null;
    if (!el) return;
    let lastPad = 0;
    const zoomAt = (factor: number, cx: number, cy: number, duration = 0) => {
      const v = rf.getViewport();
      const r = el.getBoundingClientRect();
      const k = Math.min(2, Math.max(0.2, v.zoom * factor));
      const px = cx - r.left, py = cy - r.top;
      rf.setViewport({ x: px - (px - v.x) * (k / v.zoom), y: py - (py - v.y) * (k / v.zoom), zoom: k }, { duration });
    };
    const wheel = (e: WheelEvent) => {
      if ((e.target as Element).closest('.pvis-topbar, .pvis-inspector')) return;
      moved.current = true;
      e.preventDefault();
      e.stopPropagation();
      const now = performance.now();
      const scale = e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? 400 : 1;
      const dx = e.deltaX * scale, dy = e.deltaY * scale;
      if (e.ctrlKey) { zoomAt(Math.exp(-dy * 0.01), e.clientX, e.clientY); lastPad = now; return; }
      // a mouse notch: line deltas, or a large vertical step outside a trackpad scroll
      const notch = e.deltaMode === 1 || (dx === 0 && Math.abs(dy) >= 50 && now - lastPad > 400);
      if (notch) { zoomAt(dy < 0 ? 1.2 : 1 / 1.2, e.clientX, e.clientY, 120); return; }
      lastPad = now;
      const v = rf.getViewport();
      rf.setViewport({ x: v.x - dx, y: v.y - dy, zoom: v.zoom });
    };
    let gestureK = 1;
    const gStart = (e: Event) => { e.preventDefault(); gestureK = 1; };
    const gChange = (e: Event) => {
      e.preventDefault();
      const g = e as Event & { scale: number; clientX: number; clientY: number };
      zoomAt(g.scale / gestureK, g.clientX, g.clientY);
      gestureK = g.scale;
    };
    el.addEventListener('wheel', wheel, { passive: false, capture: true });
    el.addEventListener('gesturestart', gStart);
    el.addEventListener('gesturechange', gChange);
    return () => {
      el.removeEventListener('wheel', wheel, { capture: true });
      el.removeEventListener('gesturestart', gStart);
      el.removeEventListener('gesturechange', gChange);
    };
  }, [rf]);
  // the first fit ran before the height was known
  useEffect(() => {
    if (height) requestAnimationFrame(() => rf.fitView(FIT));
  }, [height]); // eslint-disable-line react-hooks/exhaustive-deps

  const tool = (title: string, icon: React.ReactNode, onClick: () => void, disabled = false, testId?: string) => (
    <button type="button" className="iface-topo-tool" title={title} aria-label={title} onClick={onClick} disabled={disabled} data-testid={testId}>{icon}</button>
  );

  return (
    <GraphCtx.Provider value={nodeCtx}>
      <div ref={wrap} className="pvis" style={height ? { height } : undefined} data-testid="set-visual">
        <div className="pvis-canvas">
          <ReactFlow<GNode>
            nodes={nodes} edges={edges} nodeTypes={nodeTypes} onNodesChange={onNodesChange}
            onNodeClick={onNodeClick} onPaneClick={() => setSel(null)}
            nodesDraggable={false} nodesConnectable={false} edgesFocusable={false} deleteKeyCode={null}
            fitView fitViewOptions={FIT} minZoom={0.2} maxZoom={2}
            zoomOnScroll={false} panOnScroll={false} zoomOnPinch panOnDrag preventScrolling
            onMove={(e) => { if (e) moved.current = true; }}
            colorMode={theme} proOptions={{ hideAttribution: true }}
          >
            <Background variant={BackgroundVariant.Dots} gap={22} size={1} />
          </ReactFlow>
          <div className="iface-topo-topbar pvis-topbar">
            <div className="iface-topo-tools">
              {tool(t('nodes.graph.fit'), <IconScan size={14} />, () => rf.fitView({ ...FIT, duration: 300 }), false, 'pv-fit')}
              {tool(t('nodes.graph.zoomOut'), <IconZoomOut size={14} />, () => rf.zoomOut({ duration: 200 }))}
              {tool(t('nodes.graph.zoomIn'), <IconZoomIn size={14} />, () => rf.zoomIn({ duration: 200 }))}
              <span className="pvis-sep" />
              {tool(t('policy.graph.addRule'), <IconPlus size={14} />, addRule, false, 'pv-add')}
              {tool(t('policy.graph.moveUp'), <IconArrowUp size={14} />, () => move(-1), !selRule || selIdx <= 0, 'pv-up')}
              {tool(t('policy.graph.moveDown'), <IconArrowDown size={14} />, () => move(1), !selRule || selIdx >= flowLen - 1, 'pv-down')}
              {tool(t('app.delete'), <IconTrash size={14} />, remove, !selRule, 'pv-delete')}
            </div>
          </div>
        </div>
        {selNode && d && d.kind !== 'entry' && (
          <Inspector key={sel ?? ''} node={selNode} body={body} ctx={ctx} onClose={() => setSel(null)} onDelete={selRule ? remove : undefined}
            onRule={(p, patch) => commit(updateRule(body, p, patch))}
            onThen={(p, x) => commit(setThen(body, p, x))}
            onDefault={(f, x) => commit(setDefault(body, f, x))} />
        )}
      </div>
    </GraphCtx.Provider>
  );
}

/** The selected node's settings: the flow view's editors for that part of the set. */
function Inspector({ node, body, ctx, onClose, onDelete, onRule, onThen, onDefault }: {
  node: GNode; body: Body; ctx: FlowCtx;
  onClose: () => void;
  onDelete?: () => void;
  onRule: (p: Path, patch: Partial<Rule>) => void;
  onThen: (p: Path, x: Action) => void;
  onDefault: (flow: Path, x: End | undefined) => void;
}) {
  const { t } = useTranslation();
  const d = node.data;
  const names = useContext(GraphCtx).cond;

  let title = '';
  let content: React.ReactNode = null;
  const thenEditor = (p: Path, r: Rule) => (
    <TerminalEditor value={r.then} onChange={(x) => x && onThen(p, x)}
      kind={ctx.kind} policies={ctx.policies} ifaceAvailable={ctx.ifaceAvailable}
      allowFlow={p.length < MAX_FLOW_DEPTH || r.then.type === 'flow'} />
  );

  if (d.kind === 'rule' || (d.kind === 'end' && d.role === 'then') || (d.kind === 'ref' && d.path)) {
    const p = d.path!;
    const r = ruleAtPath(body, p);
    if (!r) return null;
    title = ruleLabel(t, p.map((n) => n + 1), false, r.name);
    content = d.kind === 'rule' ? (
      <>
        <Input value={r.name || ''} placeholder={t('policy.ruleName')} data-testid="pv-rule-name"
          onChange={(e) => onRule(p, { name: e.target.value || undefined })} />
        <Toggle label={t('policy.ruleEnabled')} checked={r.enabled} data-testid="pv-rule-enabled"
          onChange={(e) => onRule(p, { enabled: e.target.checked })} />
        <FormGroup label={t('policy.when')}>
          <CondEditor value={r.when} onChange={(c) => onRule(p, { when: c })} ctx={ctx.cond} />
        </FormGroup>
        <FormGroup label={t('policy.then')}>{thenEditor(p, r)}</FormGroup>
      </>
    ) : (
      <FormGroup label={t('policy.then')}>{thenEditor(p, r)}</FormGroup>
    );
  } else if (d.kind === 'end' && d.role === 'default') {
    const flow = d.path;
    const f = flowAt(body, flow);
    if (!f) return null;
    const nested = flow.length > 0;
    title = ruleLabel(t, flow.map((n) => n + 1), true);
    content = (
      <TerminalEditor value={nested ? f.def : f.def ?? builtinDefault(ctx.kind)} onChange={(x) => onDefault(flow, x as End | undefined)}
        kind={ctx.kind} policies={ctx.policies} ifaceAvailable={ctx.ifaceAvailable} allowContinue={nested} />
    );
  } else if (d.kind === 'ref') {
    title = t('policy.condSet');
    content = <div className="pvis-refname">{names.get(d.id) || d.id}</div>;
  }

  return (
    <div className="pvis-inspector" data-testid="pv-inspector" onKeyDown={(e) => e.stopPropagation()}>
      <div className="pvis-inspector-head">
        <span className="pv-ellip">{title}</span>
        <button type="button" className="pvis-inspector-x" onClick={onClose} aria-label={t('app.close')} title={t('app.close')}><IconX size={14} /></button>
      </div>
      <div className="pvis-inspector-body">{content}</div>
      {onDelete && d.kind === 'rule' && (
        <div className="pvis-inspector-foot">
          <Button size="sm" variant="danger" onClick={onDelete} data-testid="pv-inspector-delete">{t('app.delete')}</Button>
        </div>
      )}
    </div>
  );
}
