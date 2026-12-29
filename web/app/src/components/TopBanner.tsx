import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import clsx from 'clsx';
import { IconX } from '@hy2scale/ui';

/** A line at the top of a page, under the content bar: something about the page as a whole. */
export default function TopBanner({ tone = 'info', children, onClose, testId }: {
  tone?: 'info' | 'warn'; children: ReactNode; onClose?: () => void; testId?: string;
}) {
  const { t } = useTranslation();
  return (
    <div className={clsx('top-banner', tone)} role="status" data-testid={testId}>
      <div className="top-banner-body">{children}</div>
      {onClose && (
        <button type="button" className="top-banner-close" aria-label={t('app.close')} onClick={onClose}><IconX size={14} /></button>
      )}
    </div>
  );
}
