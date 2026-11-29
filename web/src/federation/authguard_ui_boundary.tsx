import { useLayoutEffect as authguard_use_layout_effect, useRef as authguard_use_ref, useState as authguard_use_state, type ReactNode as authguard_node } from 'react'
import { createPortal as authguard_create_portal } from 'react-dom'
import * as authguard_i18n from '../shared/i18n'
import * as authguard_theme from '../shared/theme'
import authguard_styles from '../shared/styles.css?inline'

export type authguard_ui_props = {
  authguard_locale?: authguard_i18n.Locale
  authguard_theme?: authguard_theme.Theme
  authguard_on_locale_change?: (authguard_value: authguard_i18n.Locale) => void
  authguard_on_theme_change?: (authguard_value: authguard_theme.Theme) => void
}

/** Lightweight isolation for pages and individual menu items; no session or router is required. */
export function authguard_ui_boundary({ children: authguard_children, authguard_class_name = '', ...authguard_props }: authguard_ui_props & { children: authguard_node; authguard_class_name?: string }) {
  const authguard_host = authguard_use_ref<HTMLDivElement>(null)
  const [authguard_shadow, authguard_set_shadow] = authguard_use_state<ShadowRoot | null>(null)
  authguard_use_layout_effect(() => {
    if (authguard_host.current) authguard_set_shadow(authguard_host.current.shadowRoot || authguard_host.current.attachShadow({ mode: 'open' }))
  }, [])
  return <div className={`authguard-remote-host ${authguard_class_name}`.trim()} ref={authguard_host}>{authguard_shadow && authguard_create_portal(<>
    <style>{authguard_styles}</style>
    <authguard_theme.ThemeProvider authguard_theme={authguard_props.authguard_theme} authguard_on_theme_change={authguard_props.authguard_on_theme_change}>
      <authguard_i18n.I18nProvider authguard_locale={authguard_props.authguard_locale} authguard_on_locale_change={authguard_props.authguard_on_locale_change}>{authguard_children}</authguard_i18n.I18nProvider>
    </authguard_theme.ThemeProvider>
  </>, authguard_shadow)}</div>
}
