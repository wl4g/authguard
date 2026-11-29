import { Languages as authguard_languages, Moon as authguard_moon, Sun as authguard_sun } from 'lucide-react'
import { useI18n as authguard_use_i18n } from './i18n'
import { authguard_locale_options } from './authguard_locales'
import { useTheme as authguard_use_theme } from './theme'

export function authguard_language_menu_item() {
  const { locale: authguard_locale, setLocale: authguard_set_locale, t: authguard_t } = authguard_use_i18n()
  return <div className="authguard-preference-row authguard-language-row" data-testid="authguard-menu-language"><span><authguard_icons.languages size={16}/>{authguard_t('language')}</span>
    <div className="authguard-segmented authguard-language-switch" role="group" aria-label={authguard_t('language')} data-testid="locale-switch">
      {authguard_locale_options.map(authguard_option => <button type="button" key={authguard_option.value} data-testid={`locale-${authguard_option.value}`} title={authguard_option.name} aria-label={authguard_option.name} aria-pressed={authguard_locale === authguard_option.value} onClick={() => authguard_set_locale(authguard_option.value)}>{authguard_option.label}</button>)}
    </div>
  </div>
}

export function authguard_theme_menu_item() {
  const { t: authguard_t } = authguard_use_i18n()
  const { authguard_resolved_theme, setTheme: authguard_set_theme } = authguard_use_theme()
  return <div className="authguard-preference-row" data-testid="authguard-menu-theme"><span>{authguard_t('authguard_appearance')}</span>
    <div className="authguard-segmented" role="group" aria-label={authguard_t('authguard_appearance')} data-testid="theme-switch">
      <button type="button" data-testid="theme-light" aria-pressed={authguard_resolved_theme === 'light'} onClick={() => authguard_set_theme('light')}><authguard_icons.sun size={14}/>{authguard_t('light')}</button>
      <button type="button" data-testid="theme-dark" aria-pressed={authguard_resolved_theme === 'dark'} onClick={() => authguard_set_theme('dark')}><authguard_icons.moon size={14}/>{authguard_t('dark')}</button>
    </div>
  </div>
}

const authguard_icons = { languages: authguard_languages, sun: authguard_sun, moon: authguard_moon }
const authguard_components = { language: authguard_language_menu_item, theme: authguard_theme_menu_item }

export function Preferences() {
  return <div className="authguard-preferences"><authguard_components.language/><authguard_components.theme/></div>
}
