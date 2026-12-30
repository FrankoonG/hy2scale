import { createContext, memo, useContext } from 'react';
import { useTranslation } from 'react-i18next';
import { Handle, Position, type NodeProps } from '@xyflow/react';
import clsx from 'clsx';
import { describeCond, describeTerminal } from '../shared';
import { condRefs, type EndData, type EntryData, type GNode, type RefData, type RuleData } from './model';

/** Names the nodes show for referenced sets. */
export interface NodeCtx { cond: Map<string, string>; policies: Map<string, string>; users: Map<string, string> }
export const GraphCtx = createContext<NodeCtx>({ cond: new Map(), policies: new Map(), users: new Map() });

export const EntryNode = memo(({ data, selected }: NodeProps<GNode>) => {
  const { t } = useTranslation();
  const d = data as EntryData;
  return (
    <div className={clsx('pv-node pv-entry', `is-${d.setKind}`, selected && 'is-sel')} data-testid="pv-entry">
      <div className="pv-entry-kind">{t(d.setKind === 'policy' ? 'policy.kindPolicy' : 'policy.kindCondition')}</div>
      <div className="pv-entry-name pv-ellip">{d.name || '—'}</div>
      <Handle type="source" position={Position.Bottom} id="out" className="pv-h" isConnectable={false} />
    </div>
  );
});

export const RuleNode = memo(({ data, selected }: NodeProps<GNode>) => {
  const { t } = useTranslation();
  const names = useContext(GraphCtx);
  const d = data as RuleData;
  const r = d.rule;
  const cond = describeCond(r.when, t, { cond: names.cond, user: names.users });
  return (
    <div className={clsx('pv-node pv-rule', !r.enabled && 'is-off', selected && 'is-sel')}
      data-testid={`pv-rule-${d.idx}`} title={[r.name, cond].filter(Boolean).join('\n')}>
      <Handle type="target" position={Position.Top} id="in" className="pv-h" isConnectable={false} />
      {condRefs(r.when).length > 0 && <Handle type="target" position={Position.Left} id="cond" className="pv-h pv-h-cond" isConnectable={false} />}
      <div className="pv-rule-head">
        <span className={clsx('pv-dot', r.enabled && 'on')} title={t('policy.ruleEnabled')} />
        <span className="pv-idx">{d.idx}</span>
        <span className="pv-ellip pv-rule-title">{r.name || cond}</span>
      </div>
      <div className="pv-rule-cond pv-ellip">{r.name ? cond : ' '}</div>
      <span className="pv-port is-match">{t('policy.graph.match')}</span>
      <span className="pv-port is-else">{t('policy.graph.else')}</span>
      <Handle type="source" position={Position.Right} id="match" className="pv-h pv-h-match" isConnectable={false} />
      <Handle type="source" position={Position.Bottom} id="else" className="pv-h" isConnectable={false} />
    </div>
  );
});

export const EndNode = memo(({ data, selected }: NodeProps<GNode>) => {
  const { t } = useTranslation();
  const names = useContext(GraphCtx);
  const d = data as EndData;
  const e = d.end;
  const text = e ? describeTerminal(e, t, names.policies) : t('policy.termKind.continue');
  const tags: string[] = [];
  if (e?.type === 'exit') {
    if (e.mode) tags.push(t(e.mode === 'quality' ? 'exit.modeStability' : 'exit.modeSpeed'));
    if (e.exit_iface) tags.push(e.exit_iface);
  }
  const cls = !e ? 'is-continue' : e.type === 'result' ? (e.result ? 'is-true' : 'is-false') : `is-${e.type}`;
  return (
    <div className={clsx('pv-node pv-end', cls, d.role === 'default' && 'is-default-end', selected && 'is-sel')}
      data-testid={d.role === 'default' ? 'pv-default' : 'pv-end'} title={[text, ...tags].join(' · ')}>
      <Handle type="target" position={d.role === 'default' ? Position.Top : Position.Left} id="in" className="pv-h" isConnectable={false} />
      {d.role === 'default' && <span className="pv-end-k">{t('policy.otherwise')}</span>}
      <span className="pv-ellip pv-end-text">{text}</span>
      {tags.length > 0 && <span className="pv-end-tag pv-ellip">{tags.join(' · ')}</span>}
    </div>
  );
});

export const RefNode = memo(({ data, selected }: NodeProps<GNode>) => {
  const { t } = useTranslation();
  const names = useContext(GraphCtx);
  const d = data as RefData;
  const isCond = d.refKind === 'condition';
  const name = (isCond ? names.cond : names.policies).get(d.id);
  return (
    <div className={clsx('pv-node pv-ref', isCond ? 'is-cond' : 'is-call', !name && 'is-missing', selected && 'is-sel')}
      data-testid={isCond ? 'pv-cref' : 'pv-call'} title={name || d.id}>
      {!isCond && <Handle type="target" position={Position.Left} id="in" className="pv-h" isConnectable={false} />}
      <div className="pv-ref-kind">{t(isCond ? 'policy.condSet' : 'policy.term.call')}</div>
      <div className="pv-ref-name pv-ellip">{name || d.id || '—'}</div>
      {isCond && <Handle type="source" position={Position.Right} id="out" className="pv-h pv-h-cond" isConnectable={false} />}
    </div>
  );
});

export const nodeTypes = { entry: EntryNode, rule: RuleNode, end: EndNode, ref: RefNode };
