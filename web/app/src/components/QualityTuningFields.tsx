import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Collapsible, FormGrid, FormGroup, Hint, Input } from '@hy2scale/ui';
import type { QualityTuning } from '@/api/types';

type Key = Exclude<keyof QualityTuning, 'preferred'>; // the numeric settings

/** The automatic values (placeholders) and accepted ranges (core/policy/quality.go). */
type Field = { key: Key; label: string; auto: number | string; min: number; max: number; step?: number; prefix?: string; suffix: string };

/** aggregate only: the bulk share of the interactive (lowest-latency) path; near paths first, far ones after N s */
const AGG_FIELDS: Field[] = [
  { key: 'interactive_share', label: 'exit.q.interactiveShare', auto: 'exit.q.auto', min: 0, max: 100, suffix: '%' },
  { key: 'far_after_s', label: 'exit.q.farAfter', auto: 'exit.q.off', min: 0, max: 120, suffix: 's' },
];

const FIELDS: Field[] = [
  { key: 'bad_ratio', label: 'exit.q.badRatio', auto: 2, min: 1.2, max: 10, step: 0.1, suffix: '×' },
  { key: 'bad_extra_ms', label: 'exit.q.badExtra', auto: 50, min: 0, max: 5000, prefix: '+', suffix: 'ms' },
  { key: 'loss_live', label: 'exit.q.lossLive', auto: 10, min: 1, max: 50, step: 0.5, suffix: '%' },
  { key: 'loss_new', label: 'exit.q.lossNew', auto: 3, min: 0.5, max: 50, step: 0.5, suffix: '%' },
  { key: 'stuck_ms', label: 'exit.q.stuck', auto: 400, min: 100, max: 10000, suffix: 'ms' },
  { key: 'baseline_min', label: 'exit.q.baseline', auto: 30, min: 1, max: 60, suffix: 'min' },
  { key: 'up_s', label: 'exit.q.up', auto: 2, min: 0.5, max: 600, step: 0.5, suffix: 's' },
  { key: 'stuck_up_s', label: 'exit.q.stuckUp', auto: 5, min: 0.5, max: 600, step: 0.5, suffix: 's' },
  { key: 'max_up_s', label: 'exit.q.maxUp', auto: 32, min: 1, max: 3600, suffix: 's' },
  { key: 'standby', label: 'exit.q.standby', auto: 3, min: 0, max: 6, suffix: '' },
];

type Draft = Partial<Record<Key, string>>;

const ALL = [...AGG_FIELDS, ...FIELDS];

function toDraft(q?: QualityTuning): Draft {
  const d: Draft = {};
  for (const f of ALL) if (q?.[f.key] !== undefined) d[f.key] = String(q[f.key]);
  return d;
}

function fromDraft(d: Draft): QualityTuning | undefined {
  const q: QualityTuning = {};
  for (const f of ALL) {
    const v = d[f.key]?.trim();
    if (!v) continue;
    const n = Number(v);
    if (Number.isFinite(n)) q[f.key] = n;
  }
  return Object.keys(q).length ? q : undefined;
}

/** Whether a field's draft value is outside its range (shown as an error). */
function invalid(f: Field, v?: string) {
  if (!v?.trim()) return false;
  const n = Number(v);
  return !Number.isFinite(n) || n < f.min || n > f.max;
}

/**
 * A quality or aggregate exit's own settings, folded by default. Empty
 * fields keep the automatic values, shown as placeholders.
 */
export function QualityTuningFields({ value, onChange, mode = 'quality' }: {
  value?: QualityTuning;
  onChange: (q?: QualityTuning) => void;
  mode?: 'quality' | 'aggregate';
}) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const [draft, setDraft] = useState<Draft>(() => toDraft(value));
  const lastRef = useRef(JSON.stringify(value ?? null));

  // a different value from the parent (another row opened): take it
  useEffect(() => {
    const sig = JSON.stringify(value ?? null);
    if (sig !== lastRef.current) {
      lastRef.current = sig;
      setDraft(toDraft(value));
    }
  }, [value]);

  const set = (k: Key, v: string) => {
    const next = { ...draft, [k]: v };
    setDraft(next);
    let q = fromDraft(next);
    if (value?.preferred) q = { ...(q || {}), preferred: value.preferred }; // kept: set on the path rows
    lastRef.current = JSON.stringify(q ?? null);
    onChange(q);
  };

  const fields = mode === 'aggregate' ? ALL : FIELDS;
  const custom = value && fields.some((f) => value[f.key] !== undefined);
  return (
    <Collapsible
      open={open}
      onToggle={setOpen}
      testId="quality-tuning-toggle"
      title={<>{t(mode === 'aggregate' ? 'exit.q.titleAgg' : 'exit.q.title')}{custom && <span className="muted"> · {t('exit.q.custom')}</span>}</>}
    >
      <div data-testid="quality-tuning">
        <FormGrid>
          {fields.map((f) => (
            <FormGroup key={f.key} label={t(f.label)}>
              <Input
                type="number"
                inputMode="decimal"
                min={f.min}
                max={f.max}
                step={f.step ?? 1}
                value={draft[f.key] ?? ''}
                placeholder={typeof f.auto === 'number' ? String(f.auto) : t(f.auto)}
                prefix={f.prefix}
                suffix={f.suffix || undefined}
                error={invalid(f, draft[f.key])}
                onChange={(e) => set(f.key, e.target.value)}
                data-testid={`quality-${f.key}`}
              />
            </FormGroup>
          ))}
        </FormGrid>
        <Hint>{t('exit.q.hint')}</Hint>
      </div>
    </Collapsible>
  );
}
