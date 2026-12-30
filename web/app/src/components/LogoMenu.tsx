import type { ReactNode } from 'react';
import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { Button, HoverCard, IconSettings, IconWaypoints, MenuItem, MenuSeparator, useModalState } from '@hy2scale/ui';
import VersionBadge from '@/components/VersionBadge';
import UpgradeUploadModal from '@/components/UpgradeUploadModal';
import { UpdateButton, hasUpdate, useSystemArch, useUpgradeFeed, useUpgradeStore } from '@/components/upgrade';
import { useNodeStore } from '@/store/node';
import { SELF_KEY } from '@/utils/nodeKeys';

/**
 * The logo at the top of the rail and its menu: this node, its version and
 * the update. The logo carries a mark while a newer release is known.
 */
export default function LogoMenu({ side, disabled, onNavigate, children }: {
  side: 'right' | 'bottom'; disabled?: boolean; onNavigate?: () => void; children: ReactNode;
}) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const node = useNodeStore((s) => s.node);
  useUpgradeFeed();
  const status = useUpgradeStore((s) => s.status);
  const { data: arch } = useSystemArch();
  const upload = useModalState();
  const update = hasUpdate(status);
  const go = (path: string, state: unknown) => { onNavigate?.(); navigate(path, { state }); };

  return (
    <>
      <HoverCard menu side={side} className="con-menu logo-menu" content={(close) => (
        <>
          <div className="logo-menu-head">
            <span className="logo-menu-name" data-testid="logo-node">{node?.name || node?.node_id}</span>
            {node?.version && <VersionBadge version={node.version} update={update} selfBuilt={arch?.official === false} />}
          </div>
          <dl className="version-menu-rows">
            {arch && (
              <>
                <dt>{t('build.platform')}</dt>
                <dd>{arch.os}/{arch.arch}</dd>
              </>
            )}
            {arch && typeof arch.official === 'boolean' && (
              <>
                <dt>{t('build.origin')}</dt>
                <dd data-testid="version-build">{arch.official ? t('build.official') : t('build.selfBuilt')}</dd>
              </>
            )}
            {status?.latest && (
              <>
                <dt>{t('settings.latestVersion')}</dt>
                <dd className={update ? 'version-menu-new' : undefined} data-testid="version-latest">
                  v{status.latest.replace(/^v/, '')}
                  {!update && <span className="version-menu-ok">{t('settings.upToDate')}</span>}
                </dd>
              </>
            )}
          </dl>
          {status?.state === 'error' && status.error && <div className="version-menu-error">{status.error}</div>}
          {(arch?.upgradable ?? arch?.in_docker) ? (
            <div className="version-menu-actions">
              <UpdateButton size="sm" />
              <Button size="sm" variant="ghost" disabled={disabled} onClick={(e) => { close(); upload.show(undefined, e.currentTarget); }}>
                {t('version.uploadPackage')}
              </Button>
            </div>
          ) : arch && <div className="version-menu-note">{t('version.manualUpgrade')}</div>}
          <MenuSeparator />
          <MenuItem icon={IconWaypoints} disabled={disabled} testId="logo-self" onClick={() => { close(); go('/nodes', { select: SELF_KEY }); }}>
            {t('app.selectSelfNode')}
          </MenuItem>
          <MenuItem icon={IconSettings} disabled={disabled} testId="logo-upgrade" onClick={() => { close(); go('/settings', { settingsTab: 'upgrade' }); }}>
            {t('version.upgradeSettings')}
          </MenuItem>
        </>
      )}>
        <button type="button" className="logo-btn" data-testid="logo-menu" data-update={update || undefined}
          aria-label={[node?.name || 'HY2 SCALE', update && t('version.updateAvailable')].filter(Boolean).join(' · ')}>
          {children}
          {update && <span className="logo-mark" data-testid="logo-update" />}
        </button>
      </HoverCard>
      <UpgradeUploadModal {...upload.modalProps} />
    </>
  );
}
