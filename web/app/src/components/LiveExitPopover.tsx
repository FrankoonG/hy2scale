import { useTranslation } from 'react-i18next';
import { useNodeStore } from '@/store/node';
import { useQuery } from '@tanstack/react-query';
import { Badge } from '@hy2scale/ui';
import { getMsessLive } from '@/api';
import type { LiveGroup, LivePath } from '@/api/types';
import { fmtBytes, fmtRate } from '@/hooks/useFormat';

export interface LiveQuery {
  user?: string;
  set?: string;
  wg?: string;
  /** the flows the direct entry decides (this host's, forwarded, relayed) */
  direct?: boolean;
}

function rate(b: number) {
  return fmtRate(Math.round(b));
}

// conns: "(n)" after a node that holds n connections to the next one
function Conns({ n }: { n?: number }) {
  if (!n || n < 2) return null;
  return <span className="live-hop-conns" data-testid="live-hop-conns">({n})</span>;
}

function PathText({ p }: { p: LivePath }) {
  const { t } = useTranslation();
  const self = useNodeStore((s) => s.node?.node_id);
  const hops = p.path.split('/');
  const up = p.hops || [];
  return (
    <span className="exit-path live-path">
      {self && (up[0] || 0) > 1 && (
        <span>
          <span className="exit-hop live-self">{self}</span>
          <Conns n={up[0]} />
          <span className="exit-path-sep">/</span>
        </span>
      )}
      {hops.map((h, i) => (
        <span key={i}>
          {i > 0 && <span className="exit-path-sep">/</span>}
          <span className="exit-hop">{h}</span>
          <Conns n={up[i + 1]} />
        </span>
      ))}
      {p.slot >= 0 && <span className="live-slot">#{p.slot + 1}</span>}
      {p.interactive && <span className="live-tag" data-testid="live-interactive">{t('live.interactive')}</span>}
    </span>
  );
}

function Carry({ p, g }: { p: LivePath; g: LiveGroup }) {
  const { t } = useTranslation();
  if (p.rate >= 1) {
    const pct = g.rate > 0 ? Math.max(4, Math.round((p.rate / g.rate) * 100)) : 0;
    return (
      <span className="live-carry">
        <span className="live-bar"><span className="live-bar-fill" style={{ width: `${pct}%` }} /></span>
        <span className="live-rate">{rate(p.rate)}</span>
      </span>
    );
  }
  if (p.conns > 0) return <span className="live-carry live-muted">{t('live.idleCarrier')}</span>;
  if (p.standby > 0) return <span className="live-carry live-muted">{t('live.standby')} ({p.standby})</span>;
  if (p.backoff > 0) return <span className="live-carry live-warn">{t('live.backoff')}</span>;
  return <span className="live-carry live-muted">—</span>;
}

const COLS = 7;

/** One exit group: a heading row, then its paths (rows of the shared table). */
function Group({ g, first }: { g: LiveGroup; first: boolean }) {
  const { t } = useTranslation();
  const ruleName = g.rule_name || g.rule || t('live.defaultEnd');
  return (
    <tbody className="live-group" data-testid="live-group">
      <tr className={first ? 'live-ghead' : 'live-ghead live-gsep'}>
        <td colSpan={COLS}>
          <div className="live-head">
            <Badge variant={g.mode === 'quality' ? 'green' : 'blue'}>
              {t(g.mode === 'quality' ? 'exit.modeQualityShort' : 'exit.modeAggregateShort')}
            </Badge>
            <span>{t('live.connCount', { count: g.conns })}</span>
            {g.conns > 0 && <span className="live-muted">{rate(g.rate)}</span>}
            {(g.bulk ?? 0) > 0 && <span className="live-muted" data-testid="live-bulk">· {t('live.bulkCount', { count: g.bulk })}</span>}
            {g.usage > 0 && <span className="live-muted">· {t('live.day')} {fmtBytes(g.usage)}</span>}
            {g.set && (
              <span className="live-rule" data-testid="live-rule">
                {g.policy_name ? `${g.policy_name} › ${ruleName}` : ruleName}
              </span>
            )}
          </div>
        </td>
      </tr>
      {g.paths.map((p, i) => (
        <tr className={p.conns > 0 ? 'live-on' : undefined} key={p.carrier} data-testid="live-row">
          <td className="live-idx">{i + 1}</td>
          <td><PathText p={p} /></td>
          <td className="live-state">
            <span className={`live-dot ${p.health || 'none'}`} />
            {t(`live.health.${p.health || 'none'}`)}
          </td>
          <td className="live-lat">
            {p.cur_ms ? `${Math.round(p.cur_ms)}/${Math.round(p.base_ms || 0)} ms` : '—'}
          </td>
          <td><Carry p={p} g={g} /></td>
          <td className="live-num">{p.conns || '—'}</td>
          <td className="live-num live-share">{g.usage > 0 && p.usage > 0 ? `${Math.max(1, Math.round((p.usage / g.usage) * 100))}%` : '—'}</td>
        </tr>
      ))}
    </tbody>
  );
}

/**
 * The live state of a user's / WireGuard peer's quality and aggregate
 * connections (tooltip content): per exit group, each path's health, the
 * traffic it carries now and its share of the last 24 hours. Polls while
 * shown.
 */
export function LiveExitPopover({ query }: { query: LiveQuery }) {
  const { t } = useTranslation();
  const { data } = useQuery({
    queryKey: ['msess-live', query.user ?? '', query.set ?? '', query.wg ?? '', !!query.direct],
    queryFn: () => getMsessLive(query),
    refetchInterval: 2000,
  });
  if (!data) return <div className="live-pop live-empty" data-testid="live-pop">{t('live.loading')}</div>;
  if (!data.groups.length) return <div className="live-pop live-empty" data-testid="live-pop">{t('live.none')}</div>;
  // one table for every group: the columns line up across groups
  return (
    <div className="live-pop" data-testid="live-pop">
      <table className="live-table">
        <thead>
          <tr>
            <th />
            <th>{t('live.path')}</th>
            <th>{t('live.state')}</th>
            <th>{t('live.latency')}</th>
            <th>{t('live.carry')}</th>
            <th className="live-num">{t('live.conns')}</th>
            <th className="live-num">{t('live.day')}</th>
          </tr>
        </thead>
        {data.groups.map((g, i) => <Group key={i} g={g} first={i === 0} />)}
      </table>
    </div>
  );
}
