import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { Button, HoverCard, useModalState } from '@hy2scale/ui';
import VersionBadge from '@/components/VersionBadge';
import UpgradeUploadModal from '@/components/UpgradeUploadModal';
import { UpdateButton, hasUpdate, useSystemArch, useUpgradeFeed, useUpgradeStore } from '@/components/upgrade';

/**
 * This node's version pill. Yellow while a newer release is known; hovering
 * or clicking it opens the version / online-update panel.
 */
export default function VersionMenu({ version }: { version: string }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  useUpgradeFeed();
  const status = useUpgradeStore((s) => s.status);
  const { data: arch } = useSystemArch();
  const upload = useModalState();
  const update = hasUpdate(status);

  return (
    <>
      <HoverCard menu className="version-menu" content={(close) => (
        <>
          <dl className="version-menu-rows">
            <dt>{t('settings.currentVersion')}</dt>
            <dd>v{version}{arch && <span className="version-menu-arch">{arch.os}/{arch.arch}</span>}</dd>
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
              <Button size="sm" variant="ghost" onClick={(e) => { close(); upload.show(undefined, e.currentTarget); }}>
                {t('version.uploadPackage')}
              </Button>
            </div>
          ) : arch && <div className="version-menu-note">{t('version.manualUpgrade')}</div>}
          <button type="button" className="hy-dropdown-item version-menu-link"
            onClick={() => { close(); navigate('/settings', { state: { settingsTab: 'upgrade' } }); }}>
            {t('version.upgradeSettings')}
          </button>
        </>
      )}>
        <button type="button" className="version-menu-btn" data-testid="version-menu"
          aria-label={update ? t('version.updateAvailable') : t('settings.upgradeTitle')}>
          <VersionBadge version={version} update={update} selfBuilt={arch?.official === false} />
        </button>
      </HoverCard>
      <UpgradeUploadModal {...upload.modalProps} />
    </>
  );
}
