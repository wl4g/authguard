import * as authguard_icons from 'lucide-react'
import { useEffect as authguard_use_effect, useRef as authguard_use_ref, useState as authguard_use_state } from 'react'
import { useAuth as authguard_use_auth } from '../core/AuthContext'
import { useApi as authguard_use_api } from '../core/ApiContext'
import { useI18n as authguard_use_i18n } from './i18n'
import * as authguard_preferences from './Preferences'
import * as authguard_items from './authguard_menu_items'
import { useNavigate as authguard_use_navigate } from 'react-router-dom'

export function authguard_profile_menu({ authguard_sign_out_id = 'sign-out', authguard_after_sign_out }: { authguard_sign_out_id?: string; authguard_after_sign_out?: () => void }) {
  const { authentication: authguard_authentication, signOut: authguard_sign_out } = authguard_use_auth()
  const { token: authguard_token, setToken: authguard_set_token } = authguard_use_api()
  const { t: authguard_t } = authguard_use_i18n()
  const [authguard_open, authguard_set_open] = authguard_use_state(false)
  const authguard_navigate = authguard_use_navigate()
  const authguard_root = authguard_use_ref<HTMLDivElement>(null)
  authguard_use_effect(() => {
    if (!authguard_open) return
    function authguard_dismiss(authguard_event: PointerEvent) {
      if (!authguard_root.current?.contains(authguard_event.target as Node)) authguard_set_open(false)
    }
    document.addEventListener('pointerdown', authguard_dismiss)
    return () => document.removeEventListener('pointerdown', authguard_dismiss)
  }, [authguard_open])
  return <div className="authguard-profile-menu" ref={authguard_root} onKeyDown={authguard_event => {
    if (authguard_event.key === 'Escape') {
      authguard_set_open(false)
      authguard_root.current?.querySelector<HTMLButtonElement>('button')?.focus()
    }
  }}>
    <button className="authguard-profile-trigger" data-testid="authguard-profile-trigger" aria-expanded={authguard_open} aria-controls="authguard-system-settings" onClick={() => authguard_set_open(!authguard_open)}>
      <span data-testid="authenticated-principal" title={authguard_authentication?.principal.principalId}>{authguard_authentication?.principal.principalId}</span><authguard_icons.ChevronDown size={16}/>
    </button>
    {authguard_open && <div className="authguard-profile-dropdown" id="authguard-system-settings" role="region" aria-label={authguard_t('authguard_settings')}>
      <b>{authguard_t('authguard_settings')}</b>
      <authguard_items.authguard_access_management_menu_item authguard_on_access_management={() => { authguard_set_open(false); authguard_navigate('/') }}/>
      <authguard_items.authguard_profile_menu_item authguard_on_profile={() => { authguard_set_open(false); authguard_navigate('/auth/profile') }}/>
      <authguard_preferences.Preferences/>
      <authguard_items.authguard_api_token_menu_item authguard_api_token={authguard_token} authguard_on_api_token_change={authguard_set_token}/>
      <authguard_items.authguard_sign_out_menu_item authguard_sign_out_id={authguard_sign_out_id} authguard_on_sign_out={authguard_sign_out} authguard_after_sign_out={authguard_after_sign_out}/>
    </div>}
  </div>
}
