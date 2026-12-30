import { useEffect, useState } from 'react';
import { useLocation } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { TabPanel } from '@hy2scale/ui';
import * as api from '@/api';
import { useAuthStore } from '@/store/auth';
import { AreaList } from '@/shell/area';
import { SaveActions } from '@/shell/ContentActions';
import { useUnsaved } from '@/store/unsaved';
import { useSystemForm, useWebForm, usePasswordForm, type SystemSection } from './settings/forms';
import NetworkTab from './settings/NetworkTab';
import DnsTab from './settings/DnsTab';
import PublicTab from './settings/PublicTab';
import NestedTab from './settings/NestedTab';
import WebTab from './settings/WebTab';
import AccountTab from './settings/AccountTab';
import UpgradeTab from './settings/UpgradeTab';
import MaintenanceTab from './settings/MaintenanceTab';
import AboutTab from './settings/AboutTab';
import TlsTab from './settings/TlsTab';
import LogsTab from './settings/LogsTab';
import FeatureGate from '@/components/FeatureGate';

type SettingsTab = 'network' | 'dns' | 'public' | 'nested' | 'web' | 'account' | 'tls' | 'logs' | 'upgrade' | 'maintenance' | 'about';

export default function SettingsPage() {
  const { t } = useTranslation();
  const forcePasswordChange = useAuthStore((s) => s.forcePasswordChange);
  const settingsQ = useQuery({ queryKey: ['settings'], queryFn: api.getUISettings });
  // Other pages may open a given sub-page (state: { settingsTab }).
  const location = useLocation();
  const wanted = (location.state as { settingsTab?: SettingsTab } | null)?.settingsTab;
  const [tab, setTab] = useState<SettingsTab>(wanted ?? 'network');
  useEffect(() => { if (wanted) setTab(wanted); }, [location.key, wanted]);
  // A forced password change leaves only the account page.
  const activeTab: SettingsTab = forcePasswordChange ? 'account' : tab;

  // Form state stays here so switching tabs keeps unsaved edits.
  const sys = useSystemForm(settingsQ);
  const web = useWebForm(settingsQ);
  const pw = usePasswordForm();

  // The sub-pages under their headings; the panel slides by their order.
  const groups: { key: string; label: string; pages: [SettingsTab, string][] }[] = [
    { key: 'node', label: t('settings.groupNode'), pages: [
      ['network', t('settings.network')],
      ['dns', t('settings.dnsTab')],
      ['public', t('settings.publicTab')],
      ['nested', t('settings.nestedTab')],
    ] },
    { key: 'access', label: t('settings.groupAccess'), pages: [
      ['web', t('settings.web')],
      ['account', t('settings.account')],
      ['tls', t('settings.tls')],
    ] },
    { key: 'system', label: t('settings.groupSystem'), pages: [
      ['logs', t('settings.logs')],
      ['upgrade', t('settings.upgrade')],
      ['maintenance', t('settings.maintenance')],
      ['about', t('settings.about')],
    ] },
  ];

  const panel = () => {
    switch (activeTab) {
      case 'network': return <NetworkTab sys={sys} settings={settingsQ.data} />;
      case 'dns': return <DnsTab sys={sys} />;
      case 'public': return <PublicTab sys={sys} />;
      case 'nested': return <NestedTab sys={sys} />;
      case 'web': return <WebTab web={web} />;
      case 'account': return <AccountTab pw={pw} forcePasswordChange={forcePasswordChange} />;
      case 'tls': return <TlsTab />;
      case 'logs': return <FeatureGate feature="logs"><LogsTab /></FeatureGate>;
      case 'upgrade': return <UpgradeTab sys={sys} settings={settingsQ.data} />;
      case 'maintenance': return <MaintenanceTab />;
      case 'about': return <AboutTab />;
    }
  };

  // Each sub-page is saved as a whole, from the content bar.
  const section: Partial<Record<SettingsTab, SystemSection>> = { network: 'network', dns: 'dns', public: 'public', nested: 'nested', upgrade: 'update' };
  const sec = section[activeTab];
  useUnsaved(Object.values(section).some((s) => sys.dirty(s)) || web.dirty || pw.dirty);
  const SAVE_ID: Partial<Record<SettingsTab, string>> = { public: 'public-ip-save', upgrade: 'auto-update-save' };
  const actions = sec ? (
    <SaveActions dirty={sys.dirty(sec)} saving={sys.saving === sec} onSave={() => sys.save(sec)} onRevert={() => sys.revert(sec)}
      disabled={sec === 'update' && settingsQ.data?.auto_update_supported === false} testId={SAVE_ID[activeTab]} />
  ) : activeTab === 'web' ? (
    <SaveActions dirty={web.dirty} saving={web.saving} onSave={web.save} onRevert={web.revert} />
  ) : activeTab === 'account' ? (
    <SaveActions dirty={pw.dirty} saving={pw.saving} onSave={pw.save} onRevert={pw.revert} saveLabel={t('settings.update')} />
  ) : null;

  return (
    <div className="hy-page">
      <AreaList groups={groups.map((g) => ({ key: g.key, label: g.label, items: g.pages.map(([key, label]) => ({
        key, label, active: key === activeTab, disabled: forcePasswordChange && key !== 'account', testId: `settings-${key}`,
        onClick: () => setTab(key),
      })) }))} />
      {actions}
      <TabPanel fill axis="y" activeKey={activeTab} keys={groups.flatMap((g) => g.pages.map(([key]) => key))}>
        {panel()}
      </TabPanel>
    </div>
  );
}
