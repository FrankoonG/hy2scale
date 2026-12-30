import { useTranslation } from 'react-i18next';
import { HoverTip, IconLink } from '@hy2scale/ui';
import type { SetRef } from '@/api/policy';

const refText = (r: SetRef, t: (k: string) => string) => [t(`policy.refKind.${r.kind}`), r.kind !== 'direct' && r.name].filter(Boolean).join(' ');

/** Who uses a set, in its directory entry: a link mark and a count, all of them on hover. */
export function RefsBadge({ refs }: { refs: SetRef[] | undefined }) {
  const { t } = useTranslation();
  if (!refs?.length) return null;
  return (
    <HoverTip side="right" label={<span className="pset-refs"><b>{t('policy.usedBy')}</b>{refs.map((r) => <span key={`${r.kind}:${r.id}`}>{refText(r, t)}</span>)}</span>}>
      <span className="pset-refbadge" data-testid="set-refs-badge"><IconLink size={11} />{refs.length}</span>
    </HoverTip>
  );
}

/** The refs as one list ("Direct, Policy set Work"). */
export const refsList = (refs: SetRef[], t: (k: string) => string) => refs.map((r) => refText(r, t)).join(', ');
