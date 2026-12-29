import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import {
  HoverCard, MenuItem, MenuRadioItem, MenuSeparator, MenuSub,
  IconCircleUser, IconLanguages, IconLogOut, IconSunMoon,
} from '@hy2scale/ui';
import i18n from '@/i18n';
import * as api from '@/api';
import { useAuthStore } from '@/store/auth';
import { signOut } from '@/hooks/authTransition';
import { languages, currentLanguage } from '@/components/PrefSwitcher';
import { useTheme, setThemePref, themePrefs, themeLabelKey } from '@/theme';

/** The account at the end of the navigation: language, theme and logout. */
export default function UserMenu({ side = 'right' }: { side?: 'right' | 'top' }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const loginUser = useAuthStore((s) => s.username);
  const forcePasswordChange = useAuthStore((s) => s.forcePasswordChange);
  const { data: me } = useQuery({ queryKey: ['me'], queryFn: api.getMe, staleTime: 60000, retry: false });
  const username = me?.username || loginUser || t('app.account');
  const { pref } = useTheme();
  const lang = currentLanguage();

  return (
    <HoverCard menu side={side} className="con-menu user-card" content={(close) => (
      <>
        <div className="user-card-name">{username}</div>
        <MenuSub icon={IconLanguages} label={t('app.language')} meta={lang.name} testId="user-menu-language">
          {languages.map((l) => (
            <MenuRadioItem key={l.code} checked={l.code === lang.code}
              onClick={() => { i18n.changeLanguage(l.code); close(); }}>{l.name}</MenuRadioItem>
          ))}
        </MenuSub>
        <MenuSub icon={IconSunMoon} label={t('app.theme')} meta={t(themeLabelKey[pref])} testId="user-menu-theme">
          {themePrefs.map((p) => (
            <MenuRadioItem key={p} checked={p === pref} testId={`user-menu-theme-${p}`}
              onClick={() => { setThemePref(p); close(); }}>{t(themeLabelKey[p])}</MenuRadioItem>
          ))}
        </MenuSub>
        <MenuSeparator />
        <MenuItem icon={IconLogOut} disabled={forcePasswordChange} testId="user-menu-logout"
          onClick={() => { close(); signOut(navigate); }}>
          {t('app.logout')}
        </MenuItem>
      </>
    )}>
      <button type="button" className="hy-sidebar-item" aria-label={username} data-testid="user-menu">
        <IconCircleUser />
        <span className="hy-sidebar-label">{username}</span>
      </button>
    </HoverCard>
  );
}
