import { ArrowRight, Fingerprint, Github, KeyRound, MessageCircle, ScanFace, Shield, Sparkles, Users, WalletCards } from 'lucide-react'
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

type AccountMethod = 'password' | 'ldap' | 'passkey' | 'wallet'
const directoryAccountLabel = 'AD (LDAP)'

export function LoginPage() {
  const { t } = useI18n()
  const location = useLocation()
  const hosted = location.pathname === '/auth/login'
  const returnTo = new URLSearchParams(location.search).get('return_to') || (hosted ? '/' : '')
  const pendingAuthorization = /^\/auth\/(?:oidc\/authorize|saml2\/sso)\?interaction_id=/.test(returnTo)
  const authorizationStarted = useRef(false)
  const [meta, setMeta] = useState<AuthnMetadata | null>(null)
  const [selectedMethod, setSelectedMethod] = useState<AccountMethod | null>(null)
  const [login, setLogin] = useState('')
  const [password, setPassword] = useState('')
  const [totp, setTotp] = useState('')
  const [ssoOpen, setSsoOpen] = useState(false)
  const [businessEmail, setBusinessEmail] = useState('')
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')

  useEffect(() => { loadMetadata().then(async value => {
    setMeta(value)
    if (value.standalone.oidcServer.enabled && !pendingAuthorization && !authorizationStarted.current) {
      authorizationStarted.current = true; setBusy('oidc')
      await beginAuthorization(value.standalone.oidcServer, returnTo)
    }
  }).catch(() => { setError(t('apiError')); setBusy(''); authorizationStarted.current = false }) }, [])
  const ldapProvider = meta?.federation.ldap[0]
  const methods = ([
    { id: 'password', enabled: meta?.standalone.password.enabled, label: t('password'), icon: KeyRound },
    { id: 'ldap', enabled: !!ldapProvider, label: directoryAccountLabel, icon: Users },
    { id: 'passkey', enabled: meta?.standalone.webauthn.enabled, label: t('passkeyMethod'), icon: ScanFace },
    { id: 'wallet', enabled: meta?.standalone.wallet.enabled, label: t('walletMethod'), icon: WalletCards },
  ] as const).filter(method => method.enabled)
  const method = (methods.find(option => option.id === selectedMethod) ?? methods[0])?.id
  const passwordProvider = method === 'ldap'
    ? ldapProvider
    : method === 'password' ? meta?.standalone.password : undefined

  function chooseMethod(next: AccountMethod | null) {
    setSelectedMethod(next)
    setPassword('')
    setTotp('')
    setError('')
  }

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
    event.preventDefault(); if (!meta || !passwordProvider) return
    setBusy('password'); setError('')
    try {
      if (meta.standalone.oidcServer.enabled && !pendingAuthorization) { await beginAuthorization(meta.standalone.oidcServer, returnTo); return }
      authenticated(await authn<CeremonyResponse>(passwordProvider.loginEndpoint, {
        method: 'POST', body: JSON.stringify({ login, password, totp: totp || null, returnTo }),
      }))
    } catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')) }
    finally { setBusy('') }
  }

  async function passkeyLogin(event: FormEvent) {
    event.preventDefault()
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
      chooseMethod(null)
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
          setBusy('oidc'); setError('')
          void beginAuthorization(meta.standalone.oidcServer, returnTo).catch(() => { setError(t('apiError')); setBusy('') })
        }}>{busy ? t('connecting') : t('login')}</button> : ssoOpen ? <form onSubmit={ssoLogin} aria-label={t('businessEmailSso')}>
          <label>{t('businessEmail')}<input data-testid="login-sso-email" type="email" autoComplete="email" autoFocus value={businessEmail} maxLength={254} placeholder={t('businessEmailPlaceholder')} onChange={event => setBusinessEmail(event.target.value)} disabled={busy !== ''} required /></label>
          <button data-testid="login-sso-continue" className="authguard-primary" disabled={busy !== ''}>{busy === 'sso' ? t('connecting') : t('continueLogin')}<ArrowRight size={18}/></button>
          <button type="button" className="authguard-back-link" disabled={busy !== ''} onClick={() => { setSsoOpen(false); setError('') }}>{t('cancel')}</button>
        </form> : <>
          {passwordProvider && <form onSubmit={passwordLogin} aria-label={method === 'ldap' ? directoryAccountLabel : t('standaloneAccount')}>
            <label>{t('loginId')}<input data-testid="login-id" autoComplete="username" value={login} onChange={event => setLogin(event.target.value)} required /></label>
            <label>{t('password')}<input data-testid="login-password" type="password" autoComplete="current-password" value={password} onChange={event => setPassword(event.target.value)} required /></label>
            {passwordProvider.totp.enabled && <label>{t('totp')}<input data-testid="login-totp" inputMode="numeric" autoComplete="one-time-code" value={totp} onChange={event => setTotp(event.target.value)} /></label>}
            <button data-testid="login-password-submit" className="authguard-primary" disabled={busy !== ''}><KeyRound size={18}/>{busy === 'password' ? t('connecting') : t('login')}</button>
          </form>}
          {method === 'passkey' && <form onSubmit={passkeyLogin} aria-label={t('passkey')}>
            <label>{t('loginId')}<input data-testid="login-id" autoComplete="username" value={login} onChange={event => setLogin(event.target.value)} required /></label>
            <button data-testid="login-webauthn" className="authguard-primary" disabled={busy !== '' || !login}><ScanFace size={18}/>{busy === 'webauthn' ? t('connecting') : t('passkey')}</button>
          </form>}
          {method === 'wallet' && <Suspense fallback={<p>{t('connecting')}</p>}>
            <WalletLogin metadata={meta} returnTo={returnTo} onAuthenticated={authenticated} busy={busy === 'wallet'} onBusyChange={active => setBusy(current => active ? 'wallet' : current === 'wallet' ? '' : current)}/>
          </Suspense>}
          {methods.length > 1 && <div className="authguard-account-methods" role="group" aria-label={t('loginMethods')}>
            {methods.map(({ id, label, icon: Icon }) => (
              <button key={id} type="button" data-testid={`login-method-${id}`} aria-pressed={id === method} disabled={busy !== ''} onClick={() => chooseMethod(id)}>
                <Icon size={16} aria-hidden="true"/><span>{label}</span>
              </button>
            ))}
          </div>}
          {(discoverEndpoint || !!federatedProviders.length) && <>
            <div className="authguard-divider"><span>{t('orFederated')}</span></div>
            {!!federatedProviders.length && <div className="authguard-provider-grid">
              {federatedProviders.map(provider => <button type="button" data-testid={`login-provider-${provider.id.toLowerCase()}`} key={provider.id} disabled={busy !== ''} onClick={() => federationLogin(provider)}>
                {providerMark[provider.id.toLowerCase()] || <Shield/>}
                <span>{provider.displayName || (provider.id === 'entraid' ? 'Microsoft Entra ID' : provider.id)}</span>
              </button>)}
            </div>}
            {discoverEndpoint && <button type="button" data-testid="login-sso" className="authguard-auth-method" disabled={busy !== ''} onClick={() => {
              setPassword(''); setTotp(''); setError(''); setSsoOpen(true)
            }}>
              <Shield size={18} aria-hidden="true"/><span>{t('businessEmailSso')}</span><ArrowRight size={16} aria-hidden="true"/>
            </button>}
          </>}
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
