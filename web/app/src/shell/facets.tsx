import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { AreaGroup } from './area';

/** One way to narrow a list: of its choices at most one is on. */
export interface Facet<T> {
  key: string;
  label: string;
  options: { key: string; label: string; test: (row: T) => boolean }[];
}

/**
 * The directory of a page that is one list: what the list can be filtered
 * by, with how many rows each choice leaves. Choices of different facets
 * add up; pressing the one that is on turns it off, "All" turns off all.
 * A choice no row meets, and a facet that would not narrow the list, are
 * not offered. `page`: the page's own name, for one that has more than the
 * list, instead of "All".
 */
export function useFacets<T>(rows: T[], facets: Facet<T>[], page?: string): { shown: T[]; groups: AreaGroup[]; filtered: boolean } {
  const { t } = useTranslation();
  const [picked, setPicked] = useState<Record<string, string>>({});
  const on = facets.map((f) => ({ f, o: f.options.find((o) => o.key === picked[f.key]) }));
  const pass = (row: T, except?: string) => on.every(({ f, o }) => !o || f.key === except || o.test(row));
  const filtered = on.some((x) => x.o);
  const groups: AreaGroup[] = [
    { key: 'all', items: [{ key: 'all', label: page ?? t('app.all'), meta: page ? undefined : rows.length, active: !filtered, keep: true, testId: 'item-all', onClick: () => setPicked({}) }] },
    ...facets.map(({ key, label, options }) => {
      const cur = picked[key];
      const open = rows.filter((x) => pass(x, key));
      const offer = options.map((o) => ({ o, total: rows.filter(o.test).length })).filter(({ o, total }) => total > 0 || o.key === cur);
      const narrows = offer.some(({ o, total }) => o.key === cur || total < rows.length);
      return {
        key, label,
        items: !narrows ? [] : offer.map(({ o }) => {
          const n = open.filter(o.test).length;
          return {
            key: `${key}:${o.key}`, label: o.label, meta: n, muted: n === 0, active: o.key === cur, keep: true, testId: `facet-${key}-${o.key}`,
            onClick: () => setPicked((p) => ({ ...p, [key]: o.key === cur ? '' : o.key })),
          };
        }),
      };
    }),
  ];
  return { shown: filtered ? rows.filter((x) => pass(x)) : rows, groups, filtered };
}

/** Exits as a facet: straight out, by a policy set, by node access, or the first path of each exit choice. */
export function exitFacet<T>(label: string, rows: T[], of: (row: T) => { key: string; label: string }[]): Facet<T> {
  const seen = new Map<string, string>();
  for (const r of rows) for (const e of of(r)) if (!seen.has(e.key)) seen.set(e.key, e.label);
  return {
    key: 'exit', label,
    options: [...seen].sort((a, b) => a[1].localeCompare(b[1], undefined, { numeric: true }))
      .map(([key, name]) => ({ key, label: name, test: (r: T) => of(r).some((e) => e.key === key) })),
  };
}
