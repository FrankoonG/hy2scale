import { lazy, Suspense, useRef, useState, type MouseEvent, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import type { BarAction } from '@/store/barActions';
import { useQueryClient } from '@tanstack/react-query';
import {
  Button, Modal, Toggle, Hint, IconDownload, IconUpload, useToast, useModalState,
} from '@hy2scale/ui';
import * as api from '@/api';
import {
  createCondition, createPolicySet, deleteCondition, deletePolicySet, getPolicy, updateCondition, updatePolicySet, updatePolicySettings,
  type PolicyConfig, type PolicySet,
} from '@/api/policy';
import { copyToClipboard } from '@/utils/clipboard';
import { downloadBlob } from '@/utils/download';

const ConfigEditor = lazy(() => import('./ConfigEditor'));
const loadFile = () => import('./rulesFile');

/**
 * Export / import of every set as one YAML file (sets referenced by name).
 * Both show the text in the YAML editor; the file can be saved, opened or
 * dropped. Page actions, plus the two dialogs.
 */
export function useRulesImportExport(cfg: PolicyConfig | undefined): { actions: BarAction[]; modal: ReactNode } {
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);
  const imp = useModalState();
  const exp = useModalState();
  const [exportText, setExportText] = useState('');
  const [text, setText] = useState('');
  const [error, setError] = useState('');
  const [overwrite, setOverwrite] = useState(false);
  const [processing, setProcessing] = useState(false);
  const [result, setResult] = useState<{ text: string; errors: string[] } | null>(null);

  const openExport = async (e: MouseEvent<HTMLElement>) => {
    try {
      const [{ exportRules }, users] = await Promise.all([loadFile(), api.getUsers()]);
      setExportText(exportRules(cfg ?? await getPolicy(), users));
      exp.show(undefined, e);
    } catch (x: any) {
      toast.error(String(x?.message || x));
    }
  };
  const download = () => {
    downloadBlob(new Blob([exportText], { type: 'application/yaml' }), 'rules.yaml');
    toast.success(t('import.exported'));
  };
  const copy = async () => { if (await copyToClipboard(exportText)) toast.success(t('app.copied')); };

  const setImport = (v: string) => { setText(v); setResult(null); setError(''); };
  const openImport = (e: MouseEvent<HTMLElement>) => { setImport(''); imp.show(undefined, e); };
  const loadText = async (file: File) => setImport(await file.text());

  const doImport = async () => {
    setProcessing(true);
    setResult(null);
    setError('');
    const errors: string[] = [];
    let added = 0;
    let skipped = 0;
    try {
      const { parseRules, resolveSet } = await loadFile();
      const data = parseRules(text);
      const [cur, users] = await Promise.all([getPolicy(), api.getUsers()]);
      const cond = new Map(cur.conditions.map((s) => [s.name, s.id]));
      const policy = new Map(cur.policies.map((s) => [s.name, s.id]));
      const user = new Map(users.map((u) => [u.username, u.id]));

      // 1. every imported set gets an id: an existing one (overwrite), a new one, or none (skipped)
      type Job = { kind: 'condition' | 'policy'; set: (typeof data.conditions)[number]; id: string; made?: boolean };
      const jobs: Job[] = [];
      for (const [kind, list, ids] of [['condition', data.conditions, cond], ['policy', data.policies, policy]] as const) {
        for (const s of list) {
          const have = ids.get(s.name);
          if (have && !overwrite) { skipped++; continue; }
          if (have) { jobs.push({ kind, set: s, id: have }); continue; }
          try {
            const made: PolicySet = kind === 'condition' ? await createCondition({ name: s.name, rules: [] }) : await createPolicySet({ name: s.name, rules: [] });
            ids.set(s.name, made.id);
            jobs.push({ kind, set: s, id: made.id, made: true });
          } catch (e: any) {
            errors.push(`${s.name}: ${e?.message || e}`);
          }
        }
      }
      // 2. their rules, references resolved (condition sets first)
      const failed: Job[] = [];
      for (const j of jobs) {
        const r = resolveSet(j.set, { cond, policy, user });
        if (r.missing.length) {
          errors.push(`${j.set.name}: ${t('rules.io.missing', { names: r.missing.join(', ') })}`);
          failed.push(j);
          continue;
        }
        try {
          const body = { id: j.id, name: j.set.name, rules: r.rules, ...(r.default ? { default: r.default } : {}) };
          if (j.kind === 'condition') await updateCondition(body); else await updatePolicySet(body);
          added++;
        } catch (e: any) {
          errors.push(`${j.set.name}: ${e?.message || e}`);
          failed.push(j);
        }
      }
      // sets created for an entry that failed are removed again (policies first)
      for (const j of [...failed].reverse()) {
        if (!j.made) continue;
        await (j.kind === 'condition' ? deleteCondition(j.id) : deletePolicySet(j.id)).catch(() => {});
        (j.kind === 'condition' ? cond : policy).delete(j.set.name);
      }
      // 3. the direct entry: set when there is none yet, or replaced on overwrite
      if (data.direct && (overwrite || !cur.direct)) {
        const id = policy.get(data.direct);
        if (id) await updatePolicySettings({ direct: id }).catch((e) => errors.push(`${t('policy.direct')}: ${e?.message || e}`));
      }
      setResult({ text: t('import.result', { added, skipped, errors: errors.length }), errors });
      await qc.invalidateQueries({ queryKey: ['policy'] });
    } catch (e: any) {
      setError(`${t('import.failed')}: ${e?.message || e}`);
    } finally {
      setProcessing(false);
    }
  };

  const actions: BarAction[] = [
    { key: 'import', label: t('import.import'), icon: <IconUpload />, onClick: openImport, testId: 'import-rules' },
    { key: 'export', label: t('import.export'), icon: <IconDownload />, onClick: openExport, testId: 'export-rules' },
  ];
  const modal = (
    <>
      <Modal open={exp.open} onClose={exp.close} animateFrom={exp.origin} wide title={t('rules.io.exportTitle')}
        footer={(
          <>
            <Button onClick={copy} data-testid="rules-export-copy">{t('rules.io.copy')}</Button>
            <span className="spacer" />
            <Button onClick={exp.close}>{t('app.close')}</Button>
            <Button variant="primary" icon={<IconDownload size={14} />} onClick={download} data-testid="rules-export-download">{t('rules.io.download')}</Button>
          </>
        )}>
        <Suspense fallback={<div className="config-editor" />}>
          <ConfigEditor value={exportText} readOnly testId="rules-export-text" />
        </Suspense>
      </Modal>
      <Modal open={imp.open} onClose={imp.close} animateFrom={imp.origin} wide title={t('import.importRules')}
        footer={(
          <>
            <Button onClick={imp.close}>{t('app.close')}</Button>
            <Button variant="primary" onClick={doImport} loading={processing} disabled={!text.trim()} data-testid="rules-import-run">{t('import.import')}</Button>
          </>
        )}>
        <div className="pio" data-testid="rules-import">
          <div className="drop-target pio-drop" role="button" tabIndex={0} data-testid="rules-import-drop"
            onClick={() => fileRef.current?.click()}
            onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileRef.current?.click(); } }}
            onDrop={(e) => { e.preventDefault(); const f = e.dataTransfer.files[0]; if (f) void loadText(f); }}
            onDragOver={(e) => e.preventDefault()}>
            <IconUpload size={14} /> {t('rules.io.dropHint')}
          </div>
          <input ref={fileRef} type="file" accept=".yaml,.yml" hidden data-testid="rules-import-file"
            onChange={(e) => { const f = e.target.files?.[0]; if (f) void loadText(f); e.target.value = ''; }} />
          <Suspense fallback={<div className="config-editor" />}>
            <ConfigEditor value={text} onChange={setImport} testId="rules-import-text" />
          </Suspense>
          <div className="pio-opts">
            <Toggle size="sm" label={t('import.overwrite')} checked={overwrite} onChange={(e) => setOverwrite(e.target.checked)} data-testid="rules-import-overwrite" />
            <Hint className="hint-small">{t('rules.io.overwriteHint')}</Hint>
          </div>
          {error && <div className="pset-error" role="alert" data-testid="rules-import-error">{error}</div>}
          {result && (
            <div className="import-result" data-testid="rules-import-result">
              {result.text}
              {result.errors.map((x, i) => <div key={i} className="import-error">{x}</div>)}
            </div>
          )}
        </div>
      </Modal>
    </>
  );
  return { actions, modal };
}
