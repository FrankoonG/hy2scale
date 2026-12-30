import { useTranslation } from 'react-i18next';
import clsx from 'clsx';
import { IconSearch, IconX } from '@hy2scale/ui';
import { useSearchScope } from '@/store/searchScope';

export const isMac = /mac|iphone|ipad/i.test(navigator.platform);

/** Opens the search; on a page it filters, shows the words and a clear button. */
export function SearchField({ onSearch, disabled, className, still }: { onSearch: () => void; disabled?: boolean; className?: string; still?: boolean }) {
  const { t } = useTranslation();
  const filter = useSearchScope((x) => x.filter);
  const filtering = filter && filter.query.trim() ? filter : null;
  return (
    <div className={clsx('con-search', filtering && 'filtering', disabled && 'off', className)}>
      <button type="button" className="con-search-open" onClick={onSearch} disabled={disabled} aria-label={t('search.title')} data-testid={still ? undefined : 'search-open'}>
        <IconSearch size={14} /><span>{filtering ? filtering.query : t('search.title')}</span>
        {!filtering && <kbd>{isMac ? '⌘K' : 'Ctrl K'}</kbd>}
      </button>
      {filtering && (
        <button type="button" className="con-search-x" aria-label={t('search.clear')} title={t('search.clear')} data-testid={still ? undefined : 'search-clear'}
          onClick={() => filtering.setQuery('')}><IconX size={12} /></button>
      )}
    </div>
  );
}
