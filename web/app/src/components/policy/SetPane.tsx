import { lazy, Suspense, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, EditableTitle, IconStar, IconTrash, SegmentedControl, useConfirm, useToast } from '@hy2scale/ui';
import {
  createCondition, createPolicySet, deleteCondition, deletePolicySet, updateCondition, updateGroup, updatePolicySet,
  getPolicyCapabilities, PolicyValidationError,
  type ConditionSet, type End, type PolicyConfig, type PolicySet, type Rule,
} from '@/api/policy';
import * as api from '@/api';
import { useNodeStore } from '@/store/node';
import { useUnsaved } from '@/store/unsaved';
import { BarButton } from '@/shell/BarButton';
import { ContentActions, SaveButtons } from '@/shell/ContentActions';
import FlowEditor from './FlowEditor';
import { issueText } from './groups';
import { refsList } from './RefsLine';
import { foldAll, foldsAt, type Folds, type SetKind } from './shared';

// CodeMirror with the YAML parser and React Flow stay out of the main
// bundle. Both load with the editor, so a tab shows at once.
const loadConfigEditor = () => import('./ConfigEditor');
const ConfigEditor = lazy(loadConfigEditor);
const loadConfig = () => import('./setConfig');
const loadVisual = () => import('./visual/VisualEditor');
const VisualEditor = lazy(loadVisual);

export type SetTab = 'flow' | 'visual' | 'config';
/** How a set is looked at: the tab, and the flow's open entries. */
export interface SetView { tab: SetTab; folds: Folds }
interface Diag { from: number; to: number; message: string }

/**
 * One condition set or policy set on the page: its name, and its rules as
 * a flow (form), a graph (visual) or in config mode (YAML). Leaving config
 * mode and saving from it both require the text to parse.
 */
export default function SetPane({ kind, group, editing, cfg, view, onDone }: {
  kind: SetKind; editing: ConditionSet | PolicySet | null;
  /** the rule group it belongs to, and the rules with that group's sets */
  group: string; cfg?: PolicyConfig;
  /** the view it opens with (the one it was saved from) */
  view?: SetView;
  /** after a save (the set's id and the view then) or a delete (null) */
  onDone: (id: string | null, view?: SetView) => void;
}) {
  const { t } = useTranslation();
  const toast = useToast();
  const confirm = useConfirm();
  const qc = useQueryClient();
  const { data: users = [] } = useQuery({ queryKey: ['users'], queryFn: api.getUsers });
  const { data: caps } = useQuery({ queryKey: ['policyCaps'], queryFn: getPolicyCapabilities, retry: false });
  const [name, setName] = useState(editing?.name ?? '');
  const [rules, setRules] = useState<Rule[]>(editing?.rules ?? []);
  const [def, setDef] = useState<End | undefined>(editing?.default);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<{ msg: string; path?: string } | null>(null);
  const [tab, setTab] = useState<SetTab>(view?.tab === 'visual' ? 'visual' : 'flow');
  const [folds, setFolds] = useState<Folds>(() => view?.folds ?? foldAll(editing?.rules ?? []));
  const fold = (patch: Folds) => setFolds((f) => ({ ...f, ...patch }));
  // what is on screen when a save comes back: the view may have changed, or the pane be gone
  const now = useRef<SetView & { here: boolean }>({ tab, folds, here: true });
  now.current.tab = tab;
  now.current.folds = folds;
  useEffect(() => { const n = now.current; n.here = true; return () => { n.here = false; }; }, []);
  const [text, setText] = useState('');
  const [diags, setDiags] = useState<Diag[]>([]);
  const { data: ifaces = [] } = useQuery({ queryKey: ['systemInterfaces'], queryFn: api.getInterfaces, enabled: tab === 'config' });
  const exitPaths = useNodeStore((s) => s.exitPaths);
  useEffect(() => { void loadVisual(); void loadConfigEditor(); }, []);

  // what it was opened with, and the config text as config mode was entered
  const opened = useRef(JSON.stringify([name, rules, def ?? null]));
  const openedText = useRef('');
  const dirty = JSON.stringify([name, rules, def ?? null]) !== opened.current || (tab === 'config' && text !== openedText.current);

  const isPolicy = kind === 'policy';
  const conditions = useMemo(() => (cfg?.conditions || []).filter((c) => c.id !== editing?.id).map((c) => ({ id: c.id, name: c.name })), [cfg, editing]);
  const policies = useMemo(() => (cfg?.policies || []).filter((p) => p.id !== editing?.id).map((p) => ({ id: p.id, name: p.name })), [cfg, editing]);
  const names = useMemo(() => new Map([...(cfg?.conditions || []), ...(cfg?.policies || [])].map((s) => [s.id, s.name])), [cfg]);
  const ctx = useMemo(() => ({
    kind, policies, ifaceAvailable: caps?.iface_terminal?.available ?? true,
    cond: { conditions, users: users.map((u) => ({ id: u.id, name: u.username })), geo: caps?.geoip ?? true },
    names: { cond: names, policies: names, user: new Map(users.map((u) => [u.id, u.username])) },
  }), [kind, policies, conditions, users, caps, names]);

  /** The config text as a flow; null (with the error shown) when it does not parse. */
  const parseText = async () => {
    const r = (await loadConfig()).parseConfig(text);
    if ('error' in r) {
      setError({ msg: t('policy.yamlSyntax', { line: r.error.line, msg: r.error.msg }) });
      setDiags([{ from: r.error.from, to: r.error.to, message: r.error.msg }]);
      return null;
    }
    return r.body;
  };

  const switchTab = async (k: string) => {
    if (k === tab) return;
    if (k === 'config') {
      openedText.current = (await loadConfig()).toYaml({ rules, default: def }, names);
      setText(openedText.current);
      setDiags([]);
    } else if (tab === 'config' && text !== openedText.current) {
      // flow and visual edit the same rules; config mode's text becomes them
      const body = await parseText();
      if (!body) return;
      setRules(body.rules);
      setDef(body.default);
    }
    setError(null);
    setTab(k as SetTab);
  };

  useEffect(() => { if (view?.tab === 'config') void switchTab('config'); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const revert = async () => {
    const [n, r, d] = JSON.parse(opened.current) as [string, Rule[], End | null];
    setName(n);
    setRules(r);
    setDef(d ?? undefined);
    setError(null);
    setDiags([]);
    if (tab === 'config') {
      openedText.current = (await loadConfig()).toYaml({ rules: r, default: d ?? undefined }, names);
      setText(openedText.current);
    }
  };

  const save = async (): Promise<boolean> => {
    const nm = name.trim();
    if (!nm) { setError({ msg: t('policy.nameRequired') }); return false; }
    if ((isPolicy ? cfg?.policies : cfg?.conditions)?.some((s) => s.name.trim() === nm && s.id !== editing?.id)) { setError({ msg: t('policy.nameTaken') }); return false; }
    let body: { rules: Rule[]; default?: End } = { rules, default: def };
    if (tab === 'config') {
      const parsed = await parseText();
      if (!parsed) return false;
      body = parsed;
    }
    setSaving(true);
    setError(null);
    try {
      const full = { name: nm, ...body };
      const res = isPolicy
        ? editing ? await updatePolicySet(group, { ...editing, ...full }) : await createPolicySet(group, full)
        : editing ? await updateCondition(group, { ...editing, ...full }) : await createCondition(group, full);
      if (res?.warnings?.length) toast.info(res.warnings.join('; '));
      await qc.invalidateQueries({ queryKey: ['policy'] });
      toast.success(t('policy.saved'));
      if (now.current.here) onDone(editing?.id ?? res.id, { tab: now.current.tab, folds: now.current.folds });
      return true;
    } catch (e: any) {
      const msg = String(e?.message || e);
      const path = e instanceof PolicyValidationError ? e.path : undefined;
      // In config mode, a validation error is marked on its line.
      const at = tab === 'config' && path ? (await loadConfig()).locate(text, path) : null;
      if (at) {
        setDiags([{ from: at.from, to: at.to, message: msg }]);
        setError({ msg: t('policy.yamlSyntax', { line: at.line, msg }) });
      } else {
        setError({ msg, path });
        if (path) fold(foldsAt(body.rules, path));
      }
      return false;
    } finally {
      setSaving(false);
    }
  };

  useUnsaved(dirty, { save, revert });

  const remove = async () => {
    if (!editing) return;
    if (!await confirm({ title: t('app.delete'), message: t('policy.deleteConfirm', { name: editing.name }), danger: true, confirmText: t('app.delete') })) return;
    try {
      if (isPolicy) await deletePolicySet(group, editing.id); else await deleteCondition(group, editing.id);
      await qc.invalidateQueries({ queryKey: ['policy'] });
      onDone(null);
    } catch (e: any) {
      const refs = e instanceof PolicyValidationError && e.refs?.length ? refsList(e.refs, t) : '';
      toast.error(refs ? t('policy.inUse', { refs }) : String(e?.message || e));
    }
  };

  const setPrimary = async () => {
    try {
      await updateGroup(group, { direct: editing!.id });
      await qc.invalidateQueries({ queryKey: ['policy'] });
      toast.success(t('policy.saved'));
    } catch (e: any) {
      toast.error(String(e?.message || e));
    }
  };

  return (
    <>
      <Card title={(
        <EditableTitle value={name} onChange={(v) => { setName(v); setError(null); }} editLabel={t('policy.rename')} autoEdit={!editing}
          kicker={t(editing ? (isPolicy ? 'policy.editPolicyShort' : 'policy.editConditionShort') : (isPolicy ? 'policy.newPolicy' : 'policy.newCondition'))}
          placeholder={t('policy.name')} testId="set-name" />
      )}>
        <div className="pset" data-testid="set-pane">
          <div className="pset-tabs" data-testid="set-tabs">
            <SegmentedControl value={tab} onChange={switchTab} items={[
              { key: 'flow', label: t('policy.tabFlow'), testId: 'set-tab-flow' },
              { key: 'visual', label: t('policy.tabVisual'), testId: 'set-tab-visual' },
              { key: 'config', label: t('policy.tabConfig'), testId: 'set-tab-config' },
            ]} />
          </div>
          {editing?.issue && cfg && <div className="pset-error" data-testid="set-issue">{t('policy.unusable.badge')} · {issueText(t, editing.issue, cfg)}</div>}
          {error && (
            <div className="pset-error" role="alert" data-testid="set-error">
              {error.msg}{error.path && <span className="mono"> · {error.path}</span>}
            </div>
          )}
          {tab === 'flow' ? (
            <FlowEditor rules={rules} onRules={setRules} def={def} onDef={setDef} ctx={ctx} folds={folds} onFolds={fold} />
          ) : tab === 'visual' ? (
            <Suspense fallback={<div className="pvis-loading" />}>
              <VisualEditor rules={rules} onRules={setRules} def={def} onDef={setDef} ctx={ctx} name={name} names={names} />
            </Suspense>
          ) : (
            <Suspense fallback={<div className="config-editor" />}>
              <ConfigEditor value={text} onChange={(v) => { setText(v); setError(null); }} extra={diags}
                data={{ kind, conditions, policies, exitPaths: exitPaths || [], users: ctx.cond.users, ifaces: (ifaces as any[]).map((i) => i.name) }} />
            </Suspense>
          )}
        </div>
      </Card>
      <ContentActions>
        {editing && isPolicy && cfg?.direct !== editing.id && <BarButton icon={IconStar} label={t('policy.group.setPrimary')} onClick={setPrimary} testId="set-primary" />}
        {editing && <BarButton icon={IconTrash} label={t('app.delete')} danger onClick={remove} testId="set-delete" />}
        <SaveButtons dirty={dirty} saving={saving} onSave={save} onRevert={revert} testId="set-save" revertTestId="set-revert" />
      </ContentActions>
    </>
  );
}
