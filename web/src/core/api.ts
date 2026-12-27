export type Principal = {
  id: string
  kind: 'USER' | 'WORKLOAD' | 'GROUP'
  display_name: string
  status: 'ACTIVE' | 'DISABLED'
  authorization_state: Record<string, unknown>
}

export type LoginResponse = {
  accessToken: string
  tokenType: 'Bearer'
  expiresIn: number
  returnUri: string
  principal: { principalId: string; kind: string; stableGroupIds: string[]; trustedClaims: Record<string, string>; acr?: string; amr: string[] }
}

export type CeremonyResponse = { principal: LoginResponse['principal']; returnUri: string }
export type BrowserSession = { principal: LoginResponse['principal'] }
export type BoundIdentity = { provider: string; issuer: string; subject: string }
export type AccountBindings = { identities: BoundIdentity[]; standaloneAccount: boolean }

export type ApplicationBrand = {
  id: string
  displayName: string
  logo: string
  theme?: { id: string; stylesheet: string } | null
}

type FederationEndpoints = {
  endpoint: string
  callbackEndpoint: string
  metadataEndpoint?: string
  tokenExchangeEndpoint?: string
}
export type StaticProviderMetadata = FederationEndpoints & { id: string; displayName?: string }
type TotpMetadata = { enabled: boolean; enrollmentChallengeEndpoint: string; enrollmentVerifyEndpoint: string }
export type AccountLinkingProvider = { id: string; protocol: string; linkEndpoint: string }
export type MobileLinkMetadata = { enabled: boolean; linkChallengeEndpoint: string; linkVerifyEndpoint: string }
export type RegistrationMetadata = {
  public: { enabled: boolean; siteKey: string; widgetScript: string; action: string }
  invitation: { enabled: boolean }
  challengeTtlSeconds: number
  activationInfoEndpoint: string
  activationChallengeEndpoint: string
  activationVerifyEndpoint: string
  linkEndpoint: string
}
export type OidcMetadata = {
  enabled: boolean; issuer: string; clientId: string; redirectUri: string; authorizationEndpoint: string; tokenEndpoint: string; jwksUri: string; scope: string
  userinfoEndpoint: string; openidConfigurationEndpoint: string; oauthAuthorizationServerEndpoint: string
}
export type AuthnMetadata = {
  version: string
  bizApp: ApplicationBrand | null
  session: { endpoint: string; logoutEndpoint: string }
  federation: {
    discoverEndpoint: string
    dynamicRoutes?: Record<'oauth2' | 'oidc' | 'saml2', FederationEndpoints>
    ldap: { id: string; loginEndpoint: string; totp: TotpMetadata }[]
    oauth2: StaticProviderMetadata[]
    oidc: StaticProviderMetadata[]
    saml2: StaticProviderMetadata[]
  }
  standalone: {
    oidcServer: OidcMetadata
    saml2Server: { enabled: boolean; entityId?: string; metadataEndpoint?: string; ssoEndpoint?: string }
    password: { enabled: boolean; loginEndpoint: string; registrationEndpoint: string; registration: RegistrationMetadata; totp: TotpMetadata }
    webauthn: { enabled: boolean; registrationChallengeEndpoint: string; registrationVerifyEndpoint: string; authenticationChallengeEndpoint: string; authenticationVerifyEndpoint: string }
    wallet: { enabled: boolean; chains: string[]; contractVerificationChains: string[]; challengeEndpoint: string; verifyEndpoint: string; linkEndpoint: string }
    mobile: MobileLinkMetadata
  }
  accountLinking: { bindingsEndpoint: string; providers: AccountLinkingProvider[] }
}

const authnBase = (import.meta.env.VITE_AUTHN_BASE_URL || '').replace(/\/$/, '')
const authzBase = (import.meta.env.VITE_AUTHZ_BASE_URL || '/auth/management').replace(/\/$/, '')

async function json<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    ...init,
    headers: { 'content-type': 'application/json', ...init?.headers },
  })
  if (!response.ok) {
    const body = await response.json().catch(() => ({})) as { message?: string; code?: string }
    throw new Error(body.message || body.code || `${response.status} ${response.statusText}`)
  }
  if (response.status === 204) return undefined as T
  return response.json() as Promise<T>
}

export function authn<T>(path: string, init?: RequestInit) { return json<T>(`${authnBase}${path}`, init) }
export function authnUrl(path: string) { return `${authnBase}${path}` }
export async function discoverFederation(path: string, domain: string): Promise<{ endpoint: string; displayName: string } | null> {
  const response = await fetch(authnUrl(path), {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ domain }),
  })
  if (!response.ok) {
    const body = await response.json().catch(() => ({})) as { error?: string; message?: string }
    if (response.status === 404 && body.error === 'sso_not_enabled') return null
    throw new Error(body.message || `${response.status} ${response.statusText}`)
  }
  return response.json() as Promise<{ endpoint: string; displayName: string }>
}
export function metadata() { return authn<AuthnMetadata>('/.well-known/authn.json') }
export function browserSession(token?: string) { return authn<BrowserSession>('/auth/session', token ? { headers: { authorization: `Bearer ${token}` } } : undefined) }
export function accountBindings(token?: string) { return authn<AccountBindings>('/auth/account/bindings', token ? { headers: { authorization: `Bearer ${token}` } } : undefined) }
export function logout() { return authn<void>('/auth/logout', { method: 'POST' }) }

export function control<T>(path: string, token: string, init?: RequestInit) {
  return json<T>(`${authzBase}${path}`, {
    ...init,
    headers: { authorization: `Bearer ${token}`, ...init?.headers },
  })
}

/** Employee APIs use the user session or a host-supplied user token, never a management key. */
export function employee<T>(path: string, token: string, init?: RequestInit) {
  return json<T>(`${authzBase}${path}`, { ...init, headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...init?.headers } })
}
