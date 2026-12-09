import type { ReactNode as authguard_node } from 'react'
import * as authguard_router from 'react-router-dom'
import * as authguard_auth from '../core/AuthContext'
import * as authguard_api from '../core/ApiContext'
import * as authguard_i18n from '../shared/i18n'
import * as authguard_ui from './authguard_ui_boundary'

export type authguard_remote_props = authguard_ui.authguard_ui_props & {
  /** Optional, short-lived management credential supplied in memory by the host. Never hardcode service tokens. */
  authguard_api_token?: string
  /** Optional canonical USER token supplied in memory. Cookies are used by default. */
  authguard_access_token?: string
  authguard_on_return: () => void
}

function authguard_session({ children: authguard_children, authguard_on_return }: { children: authguard_node; authguard_on_return: () => void }) {
  const { authentication: authguard_authentication, ready: authguard_ready } = authguard_auth.useAuth()
  const { t: authguard_t } = authguard_i18n.useI18n()
  if (!authguard_ready) return <div className="authguard-loading" role="status">{authguard_t('connecting')}</div>
  if (!authguard_authentication) return <div><a className="authguard-sign-in" href={`/auth/login?return_to=${encodeURIComponent(location.pathname + location.search)}`}>{authguard_t('authguard_sign_in')}</a><button className="authguard-return" data-testid="authguard-return" onClick={authguard_on_return}>{authguard_t('authguard_back')}</button></div>
  return authguard_children
}
const authguard_components = { session: authguard_session }

/** Each mount owns its styles, providers and router; no host header or document effects. */
export function authguard_boundary({ children: authguard_children, ...authguard_props }: authguard_remote_props & { children: authguard_node }) {
  return <authguard_ui.authguard_ui_boundary {...authguard_props}>
    <authguard_auth.AuthProvider authguard_access_token={authguard_props.authguard_access_token}><authguard_api.ApiProvider authguard_embedded authguard_api_token={authguard_props.authguard_api_token}>
      <authguard_router.MemoryRouter><authguard_components.session authguard_on_return={authguard_props.authguard_on_return}>{authguard_children}</authguard_components.session></authguard_router.MemoryRouter>
    </authguard_api.ApiProvider></authguard_auth.AuthProvider>
  </authguard_ui.authguard_ui_boundary>
}
