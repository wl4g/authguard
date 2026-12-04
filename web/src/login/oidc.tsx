import { useEffect, useRef, useState } from 'react'
import { browserSession, type OidcMetadata } from '../core/api'
import { useAuth } from '../core/AuthContext'
import { useI18n } from '../shared/i18n'

type BrowserTransaction = OidcMetadata & {
  verifier: string; nonce: string; returnTo: string; createdAt: number
}

function base64Url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function decodeBase64Url(value: string): Uint8Array<ArrayBuffer> {
  const decoded = atob(value.replace(/-/g, '+').replace(/_/g, '/'))
  return Uint8Array.from(decoded, character => character.charCodeAt(0))
}

/** The browser is a public client. Only short-lived PKCE/state is stored, never bearer tokens. */
export async function beginAuthorization(server: OidcMetadata, returnTo: string) {
  if (!crypto.subtle || new URL(server.redirectUri).origin !== location.origin) throw new Error('A secure, registered browser origin is required')
  const verifier = base64Url(crypto.getRandomValues(new Uint8Array(32)))
  const state = base64Url(crypto.getRandomValues(new Uint8Array(32)))
  const nonce = base64Url(crypto.getRandomValues(new Uint8Array(32)))
  const challenge = base64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))))
  const safeReturn = returnTo.startsWith('/') && !returnTo.startsWith('//') && !/[\\\u0000-\u001f]/.test(returnTo) ? returnTo : '/'
  const transaction: BrowserTransaction = { ...server, verifier, nonce, returnTo: safeReturn, createdAt: Date.now() }
  for (const key of Object.keys(sessionStorage)) {
    if (!key.startsWith('authguard.oidc.')) continue
    try {
      const old = JSON.parse(sessionStorage.getItem(key) || '{}') as Partial<BrowserTransaction>
      if (!old.createdAt || Date.now() - old.createdAt > 600_000) sessionStorage.removeItem(key)
    } catch { sessionStorage.removeItem(key) }
  }
  sessionStorage.setItem('authguard.oidc.' + state, JSON.stringify(transaction))
  const authorize = new URL(server.authorizationEndpoint)
  authorize.searchParams.set('client_id', server.clientId)
  authorize.searchParams.set('redirect_uri', server.redirectUri)
  authorize.searchParams.set('response_type', 'code')
  authorize.searchParams.set('scope', server.scope)
  authorize.searchParams.set('state', state)
  authorize.searchParams.set('nonce', nonce)
  authorize.searchParams.set('code_challenge_method', 'S256')
  authorize.searchParams.set('code_challenge', challenge)
  location.assign(authorize.href)
}

async function validateIdToken(token: string, transaction: BrowserTransaction) {
  const parts = token.split('.')
  if (parts.length !== 3) throw new Error('Invalid identity token')
  const header = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[0]))) as { alg?: string; kid?: string; crit?: unknown; b64?: unknown }
  if (header.alg !== 'RS256' || !header.kid || header.crit !== undefined || header.b64 !== undefined) throw new Error('Unsupported identity signature')
  const keysResponse = await fetch(transaction.jwksUri, { redirect: 'error' })
  if (!keysResponse.ok) throw new Error('Identity verification keys are unavailable')
  const keys = await keysResponse.json() as { keys: Array<JsonWebKey & { kid?: string; use?: string }> }
  const jwk = keys.keys.find(key => key.kid === header.kid && key.kty === 'RSA' && (!key.use || key.use === 'sig'))
  if (!jwk) throw new Error('Unknown identity signing key')
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify'])
  if (!await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, decodeBase64Url(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1]))) throw new Error('Identity signature verification failed')
  const claims = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[1]))) as { iss?: string; sub?: string; aud?: string | string[]; azp?: string; nonce?: string; exp?: number; iat?: number }
  const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
  if (claims.iss !== transaction.issuer || !claims.sub || !audience.includes(transaction.clientId)
    || audience.length > 1 && claims.azp !== transaction.clientId
    || claims.nonce !== transaction.nonce || typeof claims.exp !== 'number' || claims.exp <= Date.now() / 1000
    || typeof claims.iat !== 'number' || claims.iat > Date.now() / 1000 + 30) throw new Error('Identity token claims do not match this login')
  return claims.sub
}

export function OidcCallback() {
  const { accept } = useAuth()
  const { t } = useI18n()
  const [error, setError] = useState('')
  const started = useRef(false)
  useEffect(() => {
    if (started.current) return
    started.current = true
    async function completeAuthorization() {
      const query = new URLSearchParams(location.search)
      const state = query.get('state')
      if (!state || query.getAll('state').length !== 1) throw new Error('Invalid login state')
      const key = 'authguard.oidc.' + state
      const saved = sessionStorage.getItem(key)
      sessionStorage.removeItem(key)
      if (!saved) throw new Error('Login transaction is missing or already used')
      const transaction = JSON.parse(saved) as BrowserTransaction
      const redirect = new URL(transaction.redirectUri)
      if (redirect.origin !== location.origin || redirect.pathname !== location.pathname || Date.now() - transaction.createdAt > 600_000) throw new Error('Login transaction has expired or changed origin')
      if (query.has('error')) throw new Error('Authorization could not be completed')
      const code = query.get('code')
      if (!code || query.getAll('code').length !== 1) throw new Error('Authorization code is missing')
      const response = await fetch(transaction.tokenEndpoint, {
        method: 'POST', redirect: 'error', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'authorization_code', client_id: transaction.clientId, redirect_uri: transaction.redirectUri, code, code_verifier: transaction.verifier }),
      })
      if (!response.ok) throw new Error('Authorization code exchange failed')
      const reply = await response.json() as { access_token: string; token_type: string; expires_in: number; id_token: string }
      if (!reply.id_token || !reply.access_token || reply.token_type.toLowerCase() !== 'bearer') throw new Error('Invalid token response')
      const subject = await validateIdToken(reply.id_token, transaction)
      const session = await browserSession()
      if (session.principal.principalId !== subject || session.principal.kind !== 'USER') throw new Error('Browser identity does not match the authorization')
      accept({ accessToken: reply.access_token, tokenType: 'Bearer', expiresIn: reply.expires_in, returnUri: transaction.returnTo, principal: session.principal })
      location.replace(transaction.returnTo)
    }
    void completeAuthorization().catch(() => setError(t('apiError')))
  }, [accept, t])
  return <main className="authguard-security-card"><div role={error ? 'alert' : 'status'} className={error ? 'authguard-error-banner' : 'authguard-loading'}>{error || t('connecting')}</div>{error && <a className="authguard-back-link" href="/login">{t('login')}</a>}</main>
}
