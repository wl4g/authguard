import * as authguard_icons from 'lucide-react'
import { useEffect as authguard_use_effect, useState as authguard_use_state } from 'react'
import { useI18n as authguard_use_i18n } from './i18n'

export type authguard_access_menu_props = { authguard_on_access_management: () => void; authguard_disabled?: boolean }
export function authguard_access_management_menu_item(authguard_props: authguard_access_menu_props) {
  const { t: authguard_t } = authguard_use_i18n()
  return <button type="button" className="authguard-menu-item" data-testid="authguard-menu-access-management" disabled={authguard_props.authguard_disabled} onClick={authguard_props.authguard_on_access_management}><authguard_icons.ShieldCheck size={16}/>{authguard_t('authguard_access_management')}</button>
}

export type authguard_return_menu_props = { authguard_on_return: () => void }
export function authguard_return_to_workspace_menu_item(authguard_props: authguard_return_menu_props) {
  const { t: authguard_t } = authguard_use_i18n()
  return <button type="button" className="authguard-menu-item" data-testid="authguard-menu-return-to-workspace" onClick={authguard_props.authguard_on_return}><authguard_icons.LayoutDashboard size={16}/>{authguard_t('authguard_back')}</button>
}

export type authguard_api_token_menu_props = { authguard_api_token?: string; authguard_on_api_token_change: (authguard_value: string) => void }
export function authguard_api_token_menu_item({ authguard_api_token = '', authguard_on_api_token_change }: authguard_api_token_menu_props) {
  const { t: authguard_t } = authguard_use_i18n()
  const [authguard_draft, authguard_set_draft] = authguard_use_state(authguard_api_token)
  authguard_use_effect(() => { authguard_set_draft(authguard_api_token) }, [authguard_api_token])
  return <form className="authguard-api-settings" data-testid="authguard-menu-api-token" onSubmit={authguard_event => { authguard_event.preventDefault(); authguard_on_api_token_change(authguard_draft) }}>
    <label>{authguard_t('apiToken')}<input data-testid="api-token" type="password" autoComplete="off" value={authguard_draft} onChange={authguard_event => authguard_set_draft(authguard_event.target.value)}/></label>
    <button data-testid="api-token-submit" type="submit">{authguard_t('saveToken')}</button>
  </form>
}

export type authguard_sign_out_menu_props = { authguard_on_sign_out: () => void | Promise<void>; authguard_after_sign_out?: () => void; authguard_sign_out_id?: string }
export function authguard_sign_out_menu_item(authguard_props: authguard_sign_out_menu_props) {
  const { t: authguard_t } = authguard_use_i18n()
  const [authguard_busy, authguard_set_busy] = authguard_use_state(false)
  const [authguard_error, authguard_set_error] = authguard_use_state('')
  async function authguard_submit() {
    authguard_set_busy(true); authguard_set_error('')
    try { await authguard_props.authguard_on_sign_out(); authguard_props.authguard_after_sign_out?.() }
    catch (authguard_cause) { authguard_set_error(authguard_cause instanceof Error ? authguard_cause.message : authguard_t('apiError')) }
    finally { authguard_set_busy(false) }
  }
  return <>
    <button type="button" className="authguard-menu-item" data-testid={authguard_props.authguard_sign_out_id ?? 'sign-out'} disabled={authguard_busy} onClick={() => void authguard_submit()}><authguard_icons.LogOut size={16}/>{authguard_t('signOut')}</button>
    {authguard_error && <div className="authguard-error-banner" role="alert">{authguard_error}</div>}
  </>
}

export type authguard_profile_menu_props = { authguard_on_profile: () => void; authguard_disabled?: boolean }
export function authguard_profile_menu_item(props: authguard_profile_menu_props) {
  const { t } = authguard_use_i18n()
  return <button type="button" className="authguard-menu-item" data-testid="authguard-menu-profile" disabled={props.authguard_disabled} onClick={props.authguard_on_profile}><authguard_icons.UserRound size={16}/>{t('profile')}</button>
}
