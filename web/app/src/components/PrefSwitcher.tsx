import { useTranslation } from 'react-i18next';
import { HoverCard, IconChevronDown, IconLanguages, MenuRadioItem } from '@hy2scale/ui';
import i18n from '@/i18n';

export const languages = [
  { code: 'en', name: 'English' },
  { code: 'ko', name: '한국어' },
  { code: 'zh', name: '简体中文' },
];

/** The language the UI currently shows. */
export function currentLanguage(): { code: string; name: string } {
  const lang = i18n.language || 'en';
  return languages.find((l) => lang.startsWith(l.code)) || languages[0];
}

/** Login page: language picker. */
export function LanguageSwitcher() {
  const { t } = useTranslation();
  const cur = currentLanguage();
  return (
    <HoverCard menu className="con-menu" content={(close) => languages.map((l) => (
      <MenuRadioItem key={l.code} checked={l.code === cur.code} onClick={() => { i18n.changeLanguage(l.code); close(); }}>{l.name}</MenuRadioItem>
    ))}>
      <button type="button" className="hy-pref-btn" aria-label={t('app.language')} data-testid="login-language">
        <IconLanguages size={14} />
        <span>{cur.name}</span>
        <IconChevronDown className="hy-pref-caret" size={14} />
      </button>
    </HoverCard>
  );
}
