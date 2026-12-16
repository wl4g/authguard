import { Fingerprint, KeyRound, Link2, ShieldCheck, Smartphone } from 'lucide-react'
import { useEffect, useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useAuth } from '../core/AuthContext'
import { accountBindings, authn, metadata as loadMetadata, type AccountBindings, type AccountLinkingProvider, type AuthnMetadata, type BoundIdentity, type CeremonyResponse } from '../core/api'
import { useApplicationTheme } from '../shared/ApplicationTheme'
import { useI18n } from '../shared/i18n'
import * as authguard_profile from '../shared/authguard_profile_menu'
import { creationOptions, serializeRegistration } from '../login/webauthn'

type CreationOptionsJSON = Omit<PublicKeyCredentialCreationOptions, 'challenge' | 'user' | 'excludeCredentials'> & {
  challenge: string
  user: Omit<PublicKeyCredentialUserEntity, 'id'> & { id: string }
  excludeCredentials?: Array<Omit<PublicKeyCredentialDescriptor, 'id'> & { id: string }>
}

const LINK_PENDING = 'authguard.link.pending'

function providerLabel(provider: AccountLinkingProvider) {
  if (provider.protocol === 'ldap') return 'LDAP'
  if (provider.protocol === 'oidc' && provider.id === 'oidc') return 'OIDC'
  if (provider.protocol === 'saml2' && provider.id === 'saml2') return 'SAML 2.0'
  return provider.id
}

function bindingLabel(provider: string) {
  if (provider.startsWith('oauth2:')) return provider.slice('oauth2:'.length)
  if (provider === 'saml2') return 'SAML 2.0'
  if (provider === 'oidc') return 'OIDC'
  if (provider === 'ldap') return 'LDAP'
  if (provider === 'standalone') return 'local'
  return provider
}

function primaryIdentity(bindings: AccountBindings | null): BoundIdentity | null {
  return bindings && !bindings.standaloneAccount ? bindings.identities[0] || null : null
}

export function SecurityPage({ authguard_embedded = false }: { authguard_embedded?: boolean }) {
  const { authentication } = useAuth()
  const { t } = useI18n()
  const [searchParams] = useSearchParams()
  const embedded = authguard_embedded || searchParams.get('embedded') === '1'
  const [meta, setMeta] = useState<AuthnMetadata | null>(null)
  const [login, setLogin] = useState('')
  const [password, setPassword] = useState('')
  const [totp, setTotp] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [completed, setCompleted] = useState<CeremonyResponse['principal'] | null>(null)
  const [linkProvider, setLinkProvider] = useState<AccountLinkingProvider | null>(null)
  const [ldapLogin, setLdapLogin] = useState('')
  const [ldapPassword, setLdapPassword] = useState('')
  const [mobileOpen, setMobileOpen] = useState(false)
  const [phone, setPhone] = useState('')
  const [code, setCode] = useState('')
  const [challengeId, setChallengeId] = useState('')
  const [linkNotice, setLinkNotice] = useState('')
  const [bindings, setBindings] = useState<AccountBindings | null>(null)

  useEffect(() => {
    loadMetadata().then(setMeta).catch(cause => setError(String(cause)))
    if (sessionStorage.getItem(LINK_PENDING)) {
      sessionStorage.removeItem(LINK_PENDING)
      setLinkNotice(t('accountLinked'))
    }
  }, [t])
  useEffect(() => {
    accountBindings(authentication?.accessToken || undefined).then(setBindings).catch(() => undefined)
  }, [authentication?.accessToken])
  useApplicationTheme(authguard_embedded ? null : meta?.bizApp)

  const authorization = authentication?.accessToken ? { authorization: `Bearer ${authentication.accessToken}` } : undefined

  async function registerPasskey(event: FormEvent) {
    event.preventDefault()
    if (!meta) return
    setBusy(true); setError(''); setCompleted(null)
    try {
      const challenge = await authn<{ challengeId: string; options: { publicKey: CreationOptionsJSON } }>(meta.standalone.webauthn.registrationChallengeEndpoint, {
        method: 'POST', body: JSON.stringify({ login, password, totp: totp || null }),
      })
      const credential = await navigator.credentials.create(creationOptions(challenge.options)) as PublicKeyCredential | null
      if (!credential) throw new Error(t('authguard_no_passkey'))
      const result = await authn<CeremonyResponse>(meta.standalone.webauthn.registrationVerifyEndpoint, {
        method: 'POST', body: JSON.stringify({ challengeId: challenge.challengeId, credential: serializeRegistration(credential) }),
      })
      setCompleted(result.principal)
      setPassword(''); setTotp('')
    } catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')) }
    finally { setBusy(false) }
  }

  async function beginLink(provider: AccountLinkingProvider) {
    if (provider.protocol === 'ldap') { setLinkProvider(provider); return }
    setBusy(true); setError(''); setLinkNotice('')
    try {
      const returnTo = `${window.location.pathname}${window.location.search}`
      sessionStorage.setItem(LINK_PENDING, `${provider.protocol}:${provider.id}`)
      const result = await authn<{ authorizationUri: string }>(`${provider.linkEndpoint}?return_to=${encodeURIComponent(returnTo)}`, {
        method: 'POST', headers: authorization,
      })
      window.location.assign(result.authorizationUri)
    } catch (cause) {
      sessionStorage.removeItem(LINK_PENDING)
      setError(cause instanceof Error ? cause.message : t('apiError'))
      setBusy(false)
    }
  }

  async function linkLdap(event: FormEvent) {
    event.preventDefault()
    if (!linkProvider) return
    setBusy(true); setError(''); setLinkNotice('')
    try {
      await authn(linkProvider.linkEndpoint, {
        method: 'POST', headers: authorization, body: JSON.stringify({ login: ldapLogin, password: ldapPassword }),
      })
      setLinkNotice(t('accountLinked'))
      setLinkProvider(null); setLdapLogin(''); setLdapPassword('')
    } catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')) }
    finally { setBusy(false) }
  }

  async function sendCode(event: FormEvent) {
    event.preventDefault()
    if (!meta) return
    setBusy(true); setError(''); setLinkNotice('')
    try {
      const result = await authn<{ challengeId: string }>(meta.standalone.mobile.linkChallengeEndpoint, {
        method: 'POST', headers: authorization, body: JSON.stringify({ phone }),
      })
      setChallengeId(result.challengeId)
      setLinkNotice(t('codeSent'))
    } catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')) }
    finally { setBusy(false) }
  }

  async function linkMobile(event: FormEvent) {
    event.preventDefault()
    if (!meta || !challengeId) return
    setBusy(true); setError(''); setLinkNotice('')
    try {
      await authn(meta.standalone.mobile.linkVerifyEndpoint, {
        method: 'POST', headers: authorization, body: JSON.stringify({ challengeId, code }),
      })
      setLinkNotice(t('accountLinked'))
      setMobileOpen(false); setChallengeId(''); setPhone(''); setCode('')
    } catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')) }
    finally { setBusy(false) }
  }

  const Card = embedded ? 'section' : 'main'
  const brand = meta?.bizApp
  const principalId = authentication?.principal.principalId || ''
  const shortId = principalId.length > 18 ? `${principalId.slice(0, 10)}…${principalId.slice(-6)}` : principalId
  const linkOptions = meta?.accountLinking.providers || []
  const primary = primaryIdentity(bindings)
  return <div
    className={`authguard-account-security-page${embedded ? ' authguard-account-security-page--embedded' : ''}`}
    data-testid="account-security-page"
    data-embedded={embedded}
  >
    {!embedded && <header className="authguard-account-security-header">
      <div className="authguard-visual-brand">{brand?.logo ? <img src={brand.logo} alt=""/> : <Fingerprint/>}<b>{brand?.displayName || t('product')}</b></div>
      <div className="authguard-account-security-tools"><authguard_profile.authguard_profile_menu authguard_sign_out_id="account-sign-out" authguard_after_sign_out={() => window.location.assign('/auth/login')}/></div>
    </header>}
    <Card className="authguard-security-card">
      {bindings && !bindings.standaloneAccount && <section className="authguard-profile-completion" data-testid="account-profile-completion">
        <strong>{t('completeProfileTitle')}</strong>
        {primary && <p>{t('autoPrimaryAccountNotice')
          .replace('{method}', bindingLabel(primary.provider))
          .replace('{identifier}', primary.subject)}</p>}
      </section>}
      <span className="authguard-eyebrow"><ShieldCheck size={14}/> {t('accountSecurity')}</span>
      <h1>{t('manageCredentials')}</h1>
      <p>{t('stepUpHint')}</p>
      <div className="authguard-principal-chip"><small>{t('principalId')}</small><code title={principalId}>{shortId}</code></div>
      <form onSubmit={registerPasskey}>
        <label>{t('loginId')}<input data-testid="security-login-id" autoComplete="username" value={login} onChange={event => setLogin(event.target.value)} required/></label>
        <label>{t('password')}<input data-testid="security-password" type="password" autoComplete="current-password" value={password} onChange={event => setPassword(event.target.value)} required/></label>
        {meta?.standalone.password.totp.enabled && <label>{t('totp')}<input data-testid="security-totp" inputMode="numeric" autoComplete="one-time-code" value={totp} onChange={event => setTotp(event.target.value)}/></label>}
        <button data-testid="account-register-webauthn" className="authguard-primary" disabled={busy || !meta?.standalone.webauthn.enabled}><KeyRound size={18}/>{busy ? t('connecting') : t('registerPasskey')}</button>
      </form>
      {(linkOptions.length > 0 || meta?.standalone.mobile.enabled) && <section className="authguard-account-linking">
        <h2><Link2 size={16}/>{t('linkedAccounts')}</h2>
        <p>{t('linkAccountHint')}</p>
        <div className="authguard-link-options">
          {linkOptions.map(provider => <button
            type="button"
            key={`${provider.protocol}:${provider.id}`}
            data-testid={`account-link-${provider.protocol}-${provider.id}`}
            disabled={busy}
            onClick={() => void beginLink(provider)}
          >{provider.protocol === 'ldap' ? <ShieldCheck size={16}/> : <Link2 size={16}/>}{t('linkProvider')} {providerLabel(provider)}</button>)}
          {meta?.standalone.mobile.enabled && <button type="button" data-testid="account-link-mobile" disabled={busy} onClick={() => { setMobileOpen(true); setError(''); setLinkNotice('') }}>
            <Smartphone size={16}/>{t('linkProvider')} {t('mobile')}
          </button>}
        </div>
      </section>}
      {linkNotice && <div data-testid="account-link-notice" className="authguard-success-banner">{linkNotice}</div>}
      {completed && <div data-testid="account-security-result" className="authguard-success-banner">{t('passkeyAdded')} · {completed.amr.join(' + ')}</div>}
      {error && <div className="authguard-error-banner">{error}</div>}
      {!embedded && <button className="authguard-back-link" onClick={() => window.location.assign('/')}>{t('backToApplication')}</button>}
    </Card>
    {linkProvider && <div className="authguard-modal-backdrop"><div className="authguard-modal" role="dialog" aria-modal="true">
      <header><div><span className="authguard-eyebrow">LDAP</span><h3>{t('linkLdapTitle')}</h3></div><button type="button" onClick={() => setLinkProvider(null)}>{t('cancel')}</button></header>
      <p>{t('linkAccountHint')}</p>
      <form onSubmit={linkLdap}>
        <label>{t('loginId')}<input data-testid="account-link-ldap-login" autoComplete="username" value={ldapLogin} onChange={event => setLdapLogin(event.target.value)} required/></label>
        <label>{t('password')}<input data-testid="account-link-ldap-password" type="password" autoComplete="current-password" value={ldapPassword} onChange={event => setLdapPassword(event.target.value)} required/></label>
        <footer><button type="button" onClick={() => setLinkProvider(null)}>{t('cancel')}</button><button type="submit" className="authguard-primary" data-testid="account-link-ldap-submit" disabled={busy}>{t('linkProvider')}</button></footer>
      </form>
    </div></div>}
    {mobileOpen && meta && <div className="authguard-modal-backdrop"><div className="authguard-modal" role="dialog" aria-modal="true">
      <header><div><span className="authguard-eyebrow">SMS OTP</span><h3>{t('linkMobileTitle')}</h3></div><button type="button" onClick={() => setMobileOpen(false)}>{t('cancel')}</button></header>
      <p>{t('linkAccountHint')}</p>
      {challengeId ? <form onSubmit={linkMobile}>
        <label>{t('verificationCode')}<input data-testid="account-link-mobile-code" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={event => setCode(event.target.value)} required/></label>
        <footer><button type="button" onClick={() => setMobileOpen(false)}>{t('cancel')}</button><button type="submit" className="authguard-primary" data-testid="account-link-mobile-verify" disabled={busy}>{t('verifyAndLink')}</button></footer>
      </form> : <form onSubmit={sendCode}>
        <label>{t('mobileNumber')}<input data-testid="account-link-mobile-phone" inputMode="tel" autoComplete="tel" placeholder="+8613800138000" value={phone} onChange={event => setPhone(event.target.value)} required/></label>
        <footer><button type="button" onClick={() => setMobileOpen(false)}>{t('cancel')}</button><button type="submit" className="authguard-primary" data-testid="account-link-mobile-send" disabled={busy}>{t('sendCode')}</button></footer>
      </form>}
    </div></div>}
  </div>
}
