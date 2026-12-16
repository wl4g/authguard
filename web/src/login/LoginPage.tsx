import { ArrowRight, Fingerprint, Github, KeyRound, MessageCircle, ScanFace, Shield, Sparkles } from 'lucide-react'
import { lazy, Suspense, useEffect, useRef, useState, type FormEvent } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { authn, authnUrl, discoverFederation, metadata as loadMetadata, type AuthnMetadata, type StaticProviderMetadata, type CeremonyResponse } from '../core/api'
import { useI18n } from '../shared/i18n'
import { useApplicationTheme } from '../shared/ApplicationTheme'
import { Preferences } from '../shared/Preferences'
import { requestOptions, serializeAssertion } from './webauthn'
import { beginAuthorization } from './oidc'

const WalletLogin = lazy(() => import('./WalletLogin').then(module => ({ default: module.WalletLogin })))

const providerMark: Record<string, React.ReactNode> = {
  github: <Github/>, google: <span className="authguard-provider-letter">G</span>,
  entraid: <span className="authguard-provider-letter">M</span>,
  wechat: <MessageCircle/>, wecom: <MessageCircle/>, qq: <span className="authguard-provider-letter">QQ</span>,
}

export function LoginPage() {
  const { t } = useI18n()
  const location = useLocation()
  const hosted = location.pathname === '/auth/login'
  const returnTo = new URLSearchParams(location.search).get('return_to') || (hosted ? '/' : '')
  const pendingAuthorization = returnTo.startsWith('/auth/oidc/authorize?interaction_id=')
  const authorizationStarted = useRef(false)
  const [meta, setMeta] = useState<AuthnMetadata | null>(null)
  const [passwordSource, setPasswordSource] = useState<'standalone' | 'ldap'>('standalone')
  const [login, setLogin] = useState('')
  const [password, setPassword] = useState('')
  const [totp, setTotp] = useState('')
  const [ssoOpen, setSsoOpen] = useState(false)
  const [businessEmail, setBusinessEmail] = useState('')
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')

  useEffect(() => { loadMetadata().then(async value => {
    setMeta(value); if (value.federation.ldap.length) setPasswordSource('ldap')
    if (value.standalone.oidcServer.enabled && !pendingAuthorization && !authorizationStarted.current) {
      authorizationStarted.current = true; setBusy('oidc')
      await beginAuthorization(value.standalone.oidcServer, returnTo)
    }
  }).catch(() => { setError(t('apiError')); setBusy(''); authorizationStarted.current = false }) }, [])
  const ldapProvider = meta?.federation.ldap[0]
  function authenticated(result: CeremonyResponse) {
    if (hosted) {
      // AuthN has already normalized this to an allow-listed same-origin path.
      window.location.assign(result.returnUri || '/')
      return
    }
    if (meta?.standalone.oidcServer.enabled) void beginAuthorization(meta.standalone.oidcServer, '/')
    else setError(t('apiError'))
  }

  async function passwordLogin(event: FormEvent) {
    event.preventDefault(); if (!meta) return
    setBusy('password'); setError('')
    try {
      if (meta.standalone.oidcServer.enabled && !pendingAuthorization) { await beginAuthorization(meta.standalone.oidcServer, returnTo); return }
      const endpoint = passwordSource === 'ldap' ? ldapProvider!.loginEndpoint : meta.standalone.password.loginEndpoint
      authenticated(await authn<CeremonyResponse>(endpoint, {
        method: 'POST', body: JSON.stringify({ login, password, totp: totp || null, returnTo }),
      }))
    } catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')) }
    finally { setBusy('') }
  }

  async function passkeyLogin() {
    if (!meta || !login) return
    setBusy('webauthn'); setError('')
    try {
      const challenge = await authn<{ challengeId: string; options: { publicKey: PublicKeyCredentialRequestOptionsJSON } }>(meta.standalone.webauthn.authenticationChallengeEndpoint, {
        method: 'POST', body: JSON.stringify({ login }),
      })
      const credential = await navigator.credentials.get(requestOptions(challenge.options)) as PublicKeyCredential | null
      if (!credential) throw new Error(t('authguard_no_passkey'))
      authenticated(await authn<CeremonyResponse>(meta.standalone.webauthn.authenticationVerifyEndpoint, {
        method: 'POST', body: JSON.stringify({ challengeId: challenge.challengeId, credential: serializeAssertion(credential), returnTo }),
      }))
    } catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')) }
    finally { setBusy('') }
  }

  function federationLogin(provider: StaticProviderMetadata) {
    setError(''); setBusy(provider.id)
    redirectToProvider(provider.endpoint)
  }

  function redirectToProvider(endpoint: string) {
    const query = new URLSearchParams({ return_to: returnTo || '/' })
    window.location.assign(authnUrl(`${endpoint}?${query}`))
  }

  const discoverEndpoint = meta?.federation.discoverEndpoint
  const federatedProviders = meta
    ? [...meta.federation.oauth2, ...meta.federation.oidc, ...meta.federation.saml2]
    : []

  async function ssoLogin(event: FormEvent) {
    event.preventDefault()
    if (!discoverEndpoint) return
    setBusy('sso'); setError('')
    try {
      const domain = businessEmail.slice(businessEmail.lastIndexOf('@') + 1)
      const provider = await discoverFederation(discoverEndpoint, domain)
      if (provider) {
        redirectToProvider(provider.endpoint)
        return
      }
      if (meta?.standalone.password.enabled) {
        setPasswordSource('standalone')
        setPassword(''); setTotp('')
      }
      setSsoOpen(false); setError(t('ssoUnavailable')); setBusy('')
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : t('apiError')); setBusy('')
    }
  }

  // Application branding belongs only to the hosted relying-party surface.
  // The AuthGuard Dashboard keeps its own brand even if it shares a hostname in
  // a development topology.
  const brand = hosted ? meta?.bizApp : null
  const brandName = brand?.displayName || t('product')
  useApplicationTheme(brand)

  return <div className="authguard-login-page">
    <div className="authguard-login-visual">
      <div className="authguard-visual-grid"/><div className="authguard-visual-glow"/>
      <div className="authguard-visual-brand">{brand?.logo ? <img src={brand.logo} alt=""/> : <Fingerprint/>}<b>{brandName}</b></div>
      <div className="authguard-trust-orbit"><span/><span/><span/><Shield/></div>
      <div className="authguard-visual-copy"><span className="authguard-eyebrow"><Sparkles size={14}/> AUTHN FABRIC / 01</span><h1>{t('loginTitle')}</h1><p>{t('loginHint')}</p></div>
      <div className="authguard-protocol-strip"><span>OIDC</span><span>SAML 2.0</span><span>RFC 6238</span><span>WebAuthn</span><span>CAIP-122</span></div>
    </div>
    <div className="authguard-login-panel">
      <div className="authguard-login-tools"><Preferences/></div>
      <div className="authguard-login-card" aria-busy={!meta || busy !== ''}>
        <div className="authguard-mobile-brand">{brand?.logo ? <img src={brand.logo} alt=""/> : <Fingerprint/>}<b>{brandName}</b></div>
        <h2>{hosted && brand ? `${t('signInTo')} ${brandName}` : t('login')}</h2><p>{t('authenticatedAs')} <code>canonical principal</code></p>
        {!meta ? <p>{t('connecting')}</p> : meta.standalone.oidcServer.enabled && !pendingAuthorization ? <button type="button" data-testid="authguard-oidc-login" className="authguard-primary" disabled={busy !== ''} onClick={() => {
          if (!meta.standalone.oidcServer.enabled) return
          setBusy('oidc'); setError('')
          void beginAuthorization(meta.standalone.oidcServer, returnTo).catch(() => { setError(t('apiError')); setBusy('') })
        }}>{busy ? t('connecting') : t('login')}</button> : ssoOpen ? <form onSubmit={ssoLogin}>
          <label>{t('businessEmail')}<input data-testid="login-sso-email" type="email" autoComplete="email" autoFocus value={businessEmail} maxLength={254} placeholder={t('businessEmailPlaceholder')} onChange={event => setBusinessEmail(event.target.value)} disabled={busy !== ''} required /></label>
          <button data-testid="login-sso-continue" className="authguard-primary" disabled={busy !== ''}>{busy === 'sso' ? t('connecting') : t('continueLogin')}<ArrowRight size={18}/></button>
          <button type="button" className="authguard-back-link" disabled={busy !== ''} onClick={() => { setSsoOpen(false); setError('') }}>{t('cancel')}</button>
        </form> : <>
        {(meta.standalone.password.enabled || !!ldapProvider) && <form onSubmit={passwordLogin}>
          {ldapProvider && meta?.standalone.password.enabled && <label>{t('provider')}<select data-testid="login-password-source" value={passwordSource} disabled={busy !== ''} onChange={event => { setPasswordSource(event.target.value as 'standalone' | 'ldap'); setPassword(''); setTotp('') }}><option value="ldap">{t('directoryAccount')}</option><option value="standalone">{t('standaloneAccount')}</option></select></label>}
          <label>{t('loginId')}<input data-testid="login-id" autoComplete="username" value={login} onChange={event => setLogin(event.target.value)} required /></label>
          <label>{t('password')}<input data-testid="login-password" type="password" autoComplete="current-password" value={password} onChange={event => setPassword(event.target.value)} required /></label>
          {(passwordSource === 'ldap' ? ldapProvider?.totp.enabled : meta?.standalone.password.totp.enabled) && <label>{t('totp')}<input data-testid="login-totp" inputMode="numeric" autoComplete="one-time-code" value={totp} onChange={event => setTotp(event.target.value)} /></label>}
          <button data-testid="login-password-submit" className="authguard-primary" disabled={busy !== '' || !(passwordSource === 'ldap' ? !!ldapProvider : meta?.standalone.password.enabled)}><KeyRound size={18}/>{busy === 'password' ? t('connecting') : t('login')}</button>
        </form>}
        {!meta.standalone.password.enabled && !ldapProvider && meta.standalone.webauthn.enabled && <label>{t('loginId')}<input data-testid="login-id" autoComplete="username" value={login} onChange={event => setLogin(event.target.value)} required /></label>}
        {meta?.standalone.webauthn.enabled && <button data-testid="login-webauthn" className="authguard-auth-method" disabled={busy !== '' || !login} onClick={passkeyLogin}><ScanFace size={19}/><span>{t('passkey')}</span><i>FIDO2</i></button>}
        {meta.standalone.wallet.enabled && <Suspense fallback={null}><WalletLogin metadata={meta} returnTo={returnTo} onAuthenticated={authenticated}/></Suspense>}
        {(discoverEndpoint || !!federatedProviders.length) && <><div className="authguard-divider"><span>{t('orFederated')}</span></div><div className="authguard-provider-grid">
          {discoverEndpoint && <button type="button" data-testid="login-sso" disabled={busy !== ''} onClick={() => { setSsoOpen(true); setError('') }}><Shield/><span>SSO</span></button>}
          {federatedProviders.map(provider => <button data-testid={`login-provider-${provider.id.toLowerCase()}`} key={provider.id} disabled={busy !== ''} onClick={() => void federationLogin(provider)}>{providerMark[provider.id.toLowerCase()] || <Shield/>}<span>{provider.displayName || (provider.id === 'entraid' ? 'Microsoft Entra ID' : provider.id)}</span></button>)}
        </div></>}
        </>}
        {!ssoOpen && meta?.standalone.password.registration.public.enabled && <Link className="authguard-back-link" data-testid="registration-open" to="/auth/register">{t('registrationOpen')}</Link>}
        {error && <div className="authguard-error-banner" role="alert">{error}</div>}
        <div className="authguard-proof-line"><span/><small>{hosted ? t('authguard_secured_by') : t('authguard_auth_boundary')}</small></div>
      </div>
    </div>
  </div>
}

type PublicKeyCredentialRequestOptionsJSON = Omit<PublicKeyCredentialRequestOptions, 'challenge' | 'allowCredentials'> & {
  challenge: string
  allowCredentials?: Array<Omit<PublicKeyCredentialDescriptor, 'id'> & { id: string }>
}
