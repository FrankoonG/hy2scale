import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { HoverCard, MenuItem, MenuRadioItem, MenuSeparator, MenuSub, IconLanguages, IconLogOut, IconSunMoon } from '@hy2scale/ui';
import i18n from '@/i18n';
import * as api from '@/api';
import { useAuthStore } from '@/store/auth';
import { signOut } from '@/hooks/authTransition';
import { useLeave } from '@/store/unsaved';
import { languages, currentLanguage } from '@/components/PrefSwitcher';
import { useTheme, setThemePref, themePrefs, themeLabelKey } from '@/theme';

/**
 * The account at the right end of the content bar: language and logout.
 * `withTheme`: the theme too, where the bar has no room for its own button.
 */
export default function UserMenu({ withTheme }: { withTheme?: boolean }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const leave = useLeave();
  const loginUser = useAuthStore((s) => s.username);
  const forcePasswordChange = useAuthStore((s) => s.forcePasswordChange);
  const { data: me } = useQuery({ queryKey: ['me'], queryFn: api.getMe, staleTime: 60000, retry: false });
  const username = me?.username || loginUser || t('app.account');
  const { pref } = useTheme();
  const lang = currentLanguage();

  return (
    <HoverCard menu className="con-menu user-card" content={(close) => (
      <>
        <div className="user-card-name">{username}</div>
        <MenuSub icon={IconLanguages} label={t('app.language')} meta={lang.name} testId="user-menu-language">
          {languages.map((l) => (
            <MenuRadioItem key={l.code} checked={l.code === lang.code}
              onClick={() => { i18n.changeLanguage(l.code); close(); }}>{l.name}</MenuRadioItem>
          ))}
        </MenuSub>
        {withTheme && (
          <MenuSub icon={IconSunMoon} label={t('app.theme')} meta={t(themeLabelKey[pref])} testId="user-menu-theme">
            {themePrefs.map((p) => (
              <MenuRadioItem key={p} checked={p === pref} testId={`user-menu-theme-${p}`}
                onClick={() => { setThemePref(p); close(); }}>{t(themeLabelKey[p])}</MenuRadioItem>
            ))}
          </MenuSub>
        )}
        <MenuSeparator />
        <MenuItem icon={IconLogOut} disabled={forcePasswordChange} testId="user-menu-logout"
          onClick={async () => { close(); if (await leave()) signOut(navigate); }}>
          {t('app.logout')}
        </MenuItem>
      </>
    )}>
      <button type="button" className="con-me" aria-label={username} data-testid="user-menu">
        {(Array.from(username.trim())[0] ?? '?').toLocaleUpperCase()}
      </button>
    </HoverCard>
  );
}
