import { useCallback, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import clsx from 'clsx';
import { hasUpdate, useUpgradeStore } from '@/components/upgrade';
import { useIssues, type Issue } from '@/hooks/useIssues';
import { useNodeStore } from '@/store/node';
import { useNoticeMark } from '@/store/notices';

const keyOf = (node: string) => `hy2scale-notices-seen:${node}`;
function read(node: string): string[] {
  try { const v = JSON.parse(localStorage.getItem(keyOf(node)) || '[]'); return Array.isArray(v) ? v : []; } catch { return []; }
}

/**
 * The notices of this node: a newer release, an update that failed, and what
 * is wrong now. Which ones were looked at is kept in this browser; one that
 * went away and comes back is news again.
 */
export function useNotices(enabled: boolean) {
  const { t } = useTranslation();
  const node = useNodeStore((s) => s.node?.node_id) || '';
  const status = useUpgradeStore((s) => s.status);
  const { issues, ready } = useIssues(enabled);
  const setMark = useNoticeMark((s) => s.set);

  const notices = useMemo(() => {
    const list: Issue[] = [];
    const to = { to: '/settings', state: { settingsTab: 'upgrade' } };
    if (status && hasUpdate(status)) {
      const v = status.latest.replace(/^v/, '');
      list.push({ level: 'new', label: t('version.updateAvailable'), detail: `v${v}`, ids: [`update:${v}`], ...to });
    }
    if (status?.state === 'error' && status.error) list.push({ level: 'red', label: t('notice.updateFailed'), detail: status.error, ids: [`update-failed:${status.error}`], ...to });
    return [...list, ...issues];
  }, [t, status, issues]);

  const [seen, setSeen] = useState<string[]>([]);
  useEffect(() => { if (node) setSeen(read(node)); }, [node]);
  const ids = useMemo(() => notices.flatMap((n) => n.ids), [notices]);
  const keep = useCallback((next: string[]) => {
    setSeen(next);
    if (node) try { localStorage.setItem(keyOf(node), JSON.stringify(next)); } catch { /* not kept */ }
  }, [node]);
  // what is over is forgotten, once everything was asked for (a release stays: its id is its version)
  useEffect(() => {
    if (!ready) return;
    const next = seen.filter((id) => id.startsWith('update') || ids.includes(id));
    if (next.length !== seen.length) keep(next);
  }, [ready, ids, seen, keep]);
  const look = useCallback(() => {
    const more = ids.filter((id) => !seen.includes(id));
    if (more.length) keep([...seen, ...more]);
  }, [ids, seen, keep]);

  const level = (['red', 'orange', 'new'] as const).find((l) => notices.some((n) => n.level === l));
  const fresh = ids.some((id) => !seen.includes(id));
  useEffect(() => setMark(level ? { level, fresh } : null), [level, fresh, setMark]);
  return { notices, look };
}

/** The dot of the notices; breathes until they were looked at. */
export function NoticeDot() {
  const mark = useNoticeMark((s) => s.mark);
  if (!mark) return null;
  return <span className={clsx('notice-mark', mark.level, mark.fresh && 'fresh')} data-testid="notice-mark" data-fresh={mark.fresh || undefined} />;
}

/** The notices in the logo's menu; being shown, they count as looked at. */
export function NoticeList({ notices, look, disabled, onOpen }: {
  notices: Issue[]; look: () => void; disabled?: boolean; onOpen: (n: Issue) => void;
}) {
  const { t } = useTranslation();
  useEffect(look, [look]);
  return (
    <>
      <div className="notices-title">{t('notice.title')}</div>
      {notices.length === 0 ? <div className="notices-none" data-testid="notices-none">{t('notice.none')}</div> : (
        <div className="notices" data-testid="notices">
          {notices.map((n) => (
            <button key={n.ids[0]} type="button" role="menuitem" className="hy-dropdown-item notice" disabled={disabled}
              data-testid="notice" data-level={n.level} title={n.detail} onClick={() => onOpen(n)}>
              <i className={clsx('notice-dot', n.level)} />
              <span className="notice-text">
                <span>{n.label}</span>
                {n.detail && <span className="notice-detail">{n.detail}</span>}
              </span>
              {(n.count ?? 0) > 1 && <span className="hy-dd-meta">{n.count}</span>}
            </button>
          ))}
        </div>
      )}
    </>
  );
}
