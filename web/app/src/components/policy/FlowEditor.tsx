import type { MouseEvent, ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import clsx from 'clsx';
import { Badge, Fold, IconArrowRight, IconButton, IconChevronRight, IconTrash, Input, SortableList, Toggle } from '@hy2scale/ui';
import type { Action, End, Rule } from '@/api/policy';
import CondEditor, { type CondContext } from './CondEditor';
import TerminalEditor from './TerminalEditor';
import { builtinDefault, describeCond, describeTerminal, endKey, endTone, newId, ruleLabel, type Folds, type SetKind } from './shared';

/** Nested flows deeper than this are refused by the node. */
export const MAX_FLOW_DEPTH = 8;

export interface FlowCtx {
  kind: SetKind;
  cond: CondContext;
  policies: { id: string; name: string }[];
  ifaceAvailable: boolean;
  /** names the summaries show, by id */
  names: { cond: Map<string, string>; user: Map<string, string>; policies: Map<string, string> };
}

/**
 * One flow — a set's rules or a nested flow's: ordered rules (when → then)
 * and the end when none matches. The same editor serves both set kinds;
 * only the ends offered differ. A nested flow's end may be "continue".
 * An entry is a line (its switch, name and summary) that opens on a click.
 */
export default function FlowEditor({ rules, onRules, def, onDef, ctx, folds, onFolds, depth = 0, pos = [], of, testId }: {
  rules: Rule[];
  onRules: (rs: Rule[]) => void;
  def: End | undefined;
  onDef: (d: End | undefined) => void;
  ctx: FlowCtx;
  folds: Folds;
  onFolds: (patch: Folds) => void;
  depth?: number;
  /** the place and the id of the rule holding this nested flow */
  pos?: number[];
  of?: string;
  testId?: string;
}) {
  const { t } = useTranslation();
  const nested = depth > 0;
  const update = (id: string, patch: Partial<Rule>) => onRules(rules.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  const addRule = () => onRules([...rules, {
    id: newId(), enabled: true,
    then: ctx.kind === 'policy' ? { type: 'exit', paths: [''], mode: '' } : { type: 'result', result: true },
  }]);
  const end = nested ? def : def ?? builtinDefault(ctx.kind);
  const endAt = endKey(of);
  const endOpen = folds[endAt] ?? false;

  return (
    <div className={nested ? 'pflow nested' : 'pflow'} data-testid={testId ?? 'flow'}>
      <SortableList
        items={rules}
        onReorder={onRules}
        removeLabel={t('app.delete')}
        renderEnd={() => null}
        onAdd={addRule}
        addLabel={`+ ${t('policy.addRule')}`}
        testId={nested ? undefined : 'set-rules'}
        renderItem={(r) => {
          const open = folds[r.id] ?? true;
          const place = [...pos, rules.indexOf(r) + 1];
          const label = ruleLabel(t, place, false);
          const when = describeCond(r.when, t, ctx.names);
          return (
            <div className={clsx('prule', !r.enabled && 'off', open && 'open')} data-testid="set-rule">
              <Head open={open} label={r.name || label} onToggle={() => onFolds({ [r.id]: !open })}>
                <Toggle size="sm" checked={r.enabled} onChange={(e) => update(r.id, { enabled: e.target.checked })} aria-label={t('policy.ruleEnabled')} />
                <Input className="prule-name" value={r.name || ''} placeholder={label} aria-label={t('policy.ruleName')}
                  onChange={(e) => update(r.id, { name: e.target.value || undefined })} />
                <span className="prule-sum" data-testid="rule-summary">
                  {!open && (
                    <>
                      <span className="prule-cond" title={when}>{when}</span>
                      <IconArrowRight size={13} className="prule-arrow" />
                      <EndBadge end={r.then} ctx={ctx} />
                    </>
                  )}
                </span>
                <IconButton icon={IconTrash} label={t('app.delete')} variant="subtle" tone="danger" data-testid="rule-delete"
                  onClick={() => onRules(rules.filter((x) => x.id !== r.id))} />
              </Head>
              <Fold open={open}>
                <div className="prule-body">
                  <div className="prule-row">
                    <span className="prule-k">{t('policy.when')}</span>
                    <CondEditor value={r.when} onChange={(c) => update(r.id, { when: c })} ctx={ctx.cond} />
                  </div>
                  <div className="prule-row">
                    <span className="prule-k">{t('policy.then')}</span>
                    <TerminalEditor value={r.then} onChange={(x) => update(r.id, { then: x as Action })}
                      kind={ctx.kind} policies={ctx.policies} ifaceAvailable={ctx.ifaceAvailable}
                      allowFlow={depth + 1 < MAX_FLOW_DEPTH || r.then.type === 'flow'} />
                  </div>
                  {r.then.type === 'flow' && (() => {
                    const f = r.then;
                    return (
                      <FlowEditor rules={f.rules} onRules={(rs) => update(r.id, { then: { ...f, rules: rs } })}
                        def={f.default} onDef={(d) => update(r.id, { then: { ...f, default: d } })}
                        ctx={ctx} folds={folds} onFolds={onFolds} depth={depth + 1} pos={place} of={r.id} testId="sub-flow" />
                    );
                  })()}
                </div>
              </Fold>
            </div>
          );
        }}
      />
      <div className={clsx('prule prule-default', endOpen && 'open')} data-testid={nested ? 'flow-default' : 'set-default'}>
        <Head open={endOpen} label={t('policy.otherwise')} onToggle={() => onFolds({ [endAt]: !endOpen })}>
          <span className="prule-else">{t('policy.otherwise')}</span>
          {!endOpen && (
            <span className="prule-sum">
              <IconArrowRight size={13} className="prule-arrow" />
              <EndBadge end={end} ctx={ctx} />
            </span>
          )}
        </Head>
        <Fold open={endOpen}>
          <div className="prule-body">
            <TerminalEditor value={end} onChange={(x) => onDef(x as End | undefined)}
              kind={ctx.kind} policies={ctx.policies} ifaceAvailable={ctx.ifaceAvailable} allowContinue={nested} />
          </div>
        </Fold>
      </div>
    </div>
  );
}

/** An entry's line: a click on it, not on a control in it, opens or closes the entry. */
function Head({ open, label, onToggle, children }: { open: boolean; label: string; onToggle: () => void; children: ReactNode }) {
  const click = (e: MouseEvent<HTMLElement>) => {
    if (!(e.target as HTMLElement).closest('input,label,button')) onToggle();
  };
  return (
    <div className="prule-head" onClick={click}>
      <button type="button" className="prule-fold" aria-expanded={open} aria-label={label} onClick={onToggle} data-testid="rule-fold">
        <IconChevronRight size={14} />
      </button>
      {children}
    </div>
  );
}

function EndBadge({ end, ctx }: { end: Action | undefined; ctx: FlowCtx }) {
  const { t } = useTranslation();
  const text = !end ? t('policy.termKind.continue')
    : end.type === 'flow' ? `${describeTerminal(end, t, ctx.names.policies)} · ${end.rules.length}`
    : describeTerminal(end, t, ctx.names.policies);
  return <Badge variant={end ? endTone(end) : 'muted'} className="prule-end"><span title={text}>{text}</span></Badge>;
}
