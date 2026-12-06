import { Fingerprint, Mail, ShieldCheck } from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link, useLocation } from 'react-router-dom'
import QRCode from 'qrcode'
import { authn, metadata, type AuthnMetadata, type CeremonyResponse } from '../core/api'
import { useApplicationTheme } from '../shared/ApplicationTheme'
import { useI18n } from '../shared/i18n'
import { Preferences } from '../shared/Preferences'
import { useTheme } from '../shared/theme'
import { Turnstile } from './Turnstile'

type Enrollment = { challengeId: string; existingTotp: boolean; secret?: string; uri?: string; expiresAt: number }

export function RegistrationPage() {
  const { t, locale } = useI18n()
  const { authguard_resolved_theme: theme } = useTheme()
  const { pathname } = useLocation()
  const activating = pathname === '/auth/activate'
  const [code] = useState(() => new URLSearchParams(window.location.hash.slice(1)).get('code') || '')
  const [meta, setMeta] = useState<AuthnMetadata | null>(null)
  const [email, setEmail] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [password, setPassword] = useState('')
  const [token, setToken] = useState('')
  const [botAttempt, setBotAttempt] = useState(0)
  const [totp, setTotp] = useState('')
  const [enrollment, setEnrollment] = useState<Enrollment | null>(null)
  const [qr, setQr] = useState('')
  const [verified, setVerified] = useState(false)
  const [complete, setComplete] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const botError = useCallback(() => setError(t('registrationBotError')), [t])
  const registration = meta?.standalone.password.registration
  const brand = meta?.bizApp
  useApplicationTheme(brand)

  useEffect(() => {
    // Keep bearer proofs out of URLs, browser history, referrers and persistent storage.
    if (activating) window.history.replaceState(window.history.state, '', pathname)
    let disposed = false
    metadata().then(async value => {
      if (disposed) return
      setMeta(value)
      if (activating) {
        if (!code) throw new Error(t('registrationInvalidLink'))
        const info = await authn<{ email: string }>(value.standalone.password.registration.activationInfoEndpoint, {
          method: 'POST', body: JSON.stringify({ code }),
        })
        if (!disposed) { setEmail(info.email); setVerified(true) }
      }
    }).catch(cause => { if (!disposed) setError(cause instanceof Error ? cause.message : t('apiError')) })
    return () => { disposed = true }
  }, [activating, code, pathname])

  useEffect(() => {
    let disposed = false
    setQr('')
    if (enrollment?.uri) QRCode.toDataURL(enrollment.uri, { width: 208, margin: 2 }).then(value => {
      if (!disposed) setQr(value)
    }).catch(() => { if (!disposed) setError(t('apiError')) })
    return () => { disposed = true }
  }, [enrollment])

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (!registration) return
    setBusy(true); setError('')
    try {
      if (!activating) {
        await authn(meta!.standalone.password.registrationEndpoint, {
          method: 'POST', body: JSON.stringify({ email, turnstileToken: token }),
        })
        setToken(''); setComplete(true)
      } else if (!enrollment) {
        const challenge = await authn<Enrollment>(registration.activationChallengeEndpoint, {
          method: 'POST', body: JSON.stringify({ code, password, displayName }),
        })
        setPassword(''); setEnrollment(challenge)
      } else {
        await authn<CeremonyResponse>(registration.activationVerifyEndpoint, {
          method: 'POST', body: JSON.stringify({ challengeId: enrollment.challengeId, totp }),
        })
        setEnrollment(null); setTotp(''); setComplete(true)
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : t('apiError'))
      // Each submitted enrollment proof is one-use, including an incorrect code.
      if (enrollment) { setEnrollment(null); setTotp('') }
      if (!activating) { setToken(''); setBotAttempt(value => value + 1) }
    } finally { setBusy(false) }
  }

  const enabled = activating ? verified : registration?.public.enabled
  return <div className="authguard-account-security-page authguard-registration-page">
    <header className="authguard-account-security-header"><div className="authguard-brand"><Fingerprint/><b>{brand?.displayName || t('product')}</b></div><Preferences/></header>
    <section className="authguard-security-card" aria-busy={!meta || busy}>
      {activating ? <ShieldCheck/> : <Mail/>}
      <h1>{t(activating ? 'registrationActivate' : 'registrationTitle')}</h1>
      <p>{t(activating ? 'registrationActivationHint' : 'registrationHint')}</p>
      {complete ? <div role="status" data-testid="registration-complete" className="authguard-success-banner">{t(activating ? 'registrationActivated' : 'registrationEmailSent')}</div> : enabled ? <form onSubmit={submit}>
        <label>{t('registrationEmail')}<input data-testid="registration-email" type="email" autoComplete="email" value={email} readOnly={activating} onChange={event => setEmail(event.target.value)} required/></label>
        {activating && !enrollment && <>
          <label>{t('displayName')}<input data-testid="registration-display-name" autoComplete="name" maxLength={256} value={displayName} onChange={event => setDisplayName(event.target.value)} required/></label>
          <label>{t('password')}<input data-testid="registration-password" type="password" autoComplete="new-password" value={password} onChange={event => setPassword(event.target.value)} required/></label>
        </>}
        {enrollment && <>
          <p>{t(enrollment.existingTotp ? 'registrationExistingTotp' : 'registrationScanTotp')}</p>
          {qr && <img className="authguard-totp-qr" data-testid="registration-totp-qr" src={qr} alt={t('registrationScanTotp')}/>}
          {enrollment.secret && <code className="authguard-totp-secret" data-testid="registration-totp-secret">{enrollment.secret}</code>}
          <label>{t('totp')}<input data-testid="registration-totp" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6,8}" value={totp} onChange={event => setTotp(event.target.value)} required/></label>
        </>}
        {!activating && <Turnstile key={`${locale}:${theme}:${botAttempt}`} config={registration!.public} onToken={setToken} onError={botError}/>}
        <button data-testid="registration-submit" className="authguard-primary" disabled={busy || (!activating && !token)}>{t(busy ? 'connecting' : !activating ? 'registrationSend' : enrollment ? 'registrationConfirm' : 'registrationSetup')}</button>
      </form> : meta && !error && <p data-testid="registration-disabled">{t(registration?.invitation.enabled ? 'registrationInvitationOnly' : 'registrationDisabled')}</p>}
      {error && <div role="alert" className="authguard-error-banner">{error}</div>}
      <Link className="authguard-back-link" to="/auth/login">{t('registrationBack')}</Link>
    </section>
  </div>
}
