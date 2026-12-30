import { HoverCard, IconMoon, IconSun, IconSunMoon, MenuRadioItem } from '@hy2scale/ui';
import { useTranslation } from 'react-i18next';
import { useTheme, setThemePref, themePrefs, themeLabelKey } from '@/theme';

const ICONS = { system: IconSunMoon, light: IconSun, dark: IconMoon };

/** The theme, in the content bar. The icon is the choice made, not what it comes to. */
export default function ThemeMenu() {
  const { t } = useTranslation();
  const { pref } = useTheme();
  const Icon = ICONS[pref];
  return (
    <HoverCard menu className="con-menu" content={(close) => themePrefs.map((p) => (
      <MenuRadioItem key={p} icon={ICONS[p]} checked={p === pref} testId={`theme-${p}`}
        onClick={() => { setThemePref(p); close(); }}>{t(themeLabelKey[p])}</MenuRadioItem>
    ))}>
      <button type="button" className="con-icon" aria-label={`${t('app.theme')}: ${t(themeLabelKey[pref])}`} data-testid="theme-menu"><Icon size={16} /></button>
    </HoverCard>
  );
}
