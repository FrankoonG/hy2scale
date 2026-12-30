import { useEffect, useRef, type ReactNode } from 'react';
import { create } from 'zustand';

/** One thing a page's search finds. */
export interface ScopeItem {
  key: string;
  label: ReactNode;
  /** a second, quieter text */
  sub?: ReactNode;
  icon?: ReactNode;
  run: () => void;
}

/** A page's own filter: the search field shows its words, typing drives it. */
export interface PageFilter {
  query: string;
  setQuery: (q: string) => void;
  /** what is filtered, when it is a sub-page's list and not the page */
  name?: string;
}

interface State {
  /** what the page's directory lists, narrowed by the words typed */
  results: ((q: string) => ScopeItem[]) | null;
  filter: PageFilter | null;
}

/**
 * What the search finds on the page shown: the objects its directory
 * lists (AreaList offers them), or, on a page that is one long list, a
 * filter. A page with neither gets the global search.
 */
export const useSearchScope = create<State>(() => ({ results: null, filter: null }));

/** Offers the directory's objects while it is mounted. */
export function useScopeResults(results: (q: string) => ScopeItem[]) {
  const latest = useRef(results);
  latest.current = results;
  useEffect(() => {
    const own = (q: string) => latest.current(q);
    useSearchScope.setState({ results: own });
    return () => { if (useSearchScope.getState().results === own) useSearchScope.setState({ results: null }); };
  }, []);
}

/** Lets the search field filter the page while it is shown. */
export function usePageFilter(query: string, setQuery: (q: string) => void, name?: string) {
  const latest = useRef(setQuery);
  latest.current = setQuery;
  useEffect(() => {
    useSearchScope.setState({ filter: { query, setQuery: (q) => latest.current(q), name } });
  }, [query, name]);
  useEffect(() => () => useSearchScope.setState({ filter: null }), []);
}
