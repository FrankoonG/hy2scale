import { useTranslation } from 'react-i18next';
import { HoverTip, IconLink } from '@hy2scale/ui';
import type { SetRef } from '@/api/policy';

const refText = (r: SetRef, t: (k: string) => string) => [t(`policy.refKind.${r.kind}`), r.kind !== 'direct' && r.name].filter(Boolean).join(' ');

/**
 * Who uses a set or enters a group, in the directory: a link mark and a
 * count, all of them on hover. (A set's being the primary one has its own mark.)
 */
export function RefsBadge({ refs: all, set }: { refs: SetRef[] | undefined; set?: boolean }) {
  const { t } = useTranslation();
  const refs = set ? all?.filter((r) => r.kind !== 'direct') : all;
  if (!refs?.length) return null;
  return (
    <HoverTip side="right" label={<span className="pset-refs"><b>{t('policy.usedBy')}</b>{refs.map((r) => <span key={`${r.kind}:${r.id}`}>{refText(r, t)}</span>)}</span>}>
      <span className="pset-refbadge" data-testid="set-refs-badge"><IconLink size={11} />{refs.length}</span>
    </HoverTip>
  );
}

/** The refs as one list ("Direct, Policy set Work"). */
export const refsList = (refs: SetRef[], t: (k: string) => string) => refs.map((r) => refText(r, t)).join(', ');
