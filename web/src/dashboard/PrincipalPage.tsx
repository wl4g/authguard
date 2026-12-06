import { CloudDownload, Plus, Send, RefreshCw, Search, ToggleLeft, ToggleRight, Trash2, UserRound, X } from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { useApi } from '../core/ApiContext'
import { control, metadata, type Principal } from '../core/api'
import { useI18n } from '../shared/i18n'

type PrincipalPageData = { total: number; items: Principal[]; next_cursor?: string }
type Projection = { reference: { provider_id: string; issuer: string; external_id: string }; kind: Principal['kind']; display_name: string; username?: string; email?: string; enabled: boolean }

export function PrincipalPage() {
  const { t } = useI18n(); const { token } = useApi()
  const [page, setPage] = useState<PrincipalPageData>({ total: 0, items: [] }); const [query, setQuery] = useState('')
  const [canInvite, setCanInvite] = useState(false)
  const [mode, setMode] = useState<{ invite: Principal | null } | 'federated' | null>(null); const [error, setError] = useState(''); const [busy, setBusy] = useState(false)
  const load = useCallback(async () => {
    if (!token) return
    setBusy(true); setError('')
    try { setPage(await control<PrincipalPageData>(`/api/v1/principals?query=${encodeURIComponent(query)}&limit=50`, token)) }
    catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')) }
    finally { setBusy(false) }
  }, [query, t, token])
  useEffect(() => { void load() }, [load])
  useEffect(() => {
    let active = true
    metadata().then(value => { if (active) setCanInvite(value.standalone.password.registration.invitation.enabled) }).catch(() => {})
    return () => { active = false }
  }, [])
  async function status(principal: Principal) {
    try { await control(`/api/v1/principals/${encodeURIComponent(principal.id)}`, token, { method: 'PATCH', body: JSON.stringify({ status: principal.status === 'ACTIVE' ? 'DISABLED' : 'ACTIVE' }) }); await load() }
    catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')) }
  }
  async function remove(principal: Principal) {
    if (!confirm(`${t('remove')} ${principal.id}?`)) return
    try { await control(`/api/v1/principals/${encodeURIComponent(principal.id)}`, token, { method: 'DELETE' }); await load() }
    catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')) }
  }
  return <section>
    <div className="authguard-page-heading authguard-compact"><div><span className="authguard-eyebrow">CANONICAL IDENTITY</span><h1>{t('principals')}</h1><p>{page.total} {t('authguard_principal_count')}</p></div><button className="authguard-icon-button" onClick={load}><RefreshCw className={busy ? 'authguard-spin' : ''}/></button></div>
    <div className="authguard-data-card"><div className="authguard-data-toolbar"><div className="authguard-search-box"><Search/><input value={query} onChange={event => setQuery(event.target.value)} onKeyDown={event => event.key === 'Enter' && load()} placeholder={t('search')}/></div><div><button data-testid="principal-federated-open" onClick={() => setMode('federated')}><CloudDownload/>{t('federatedSearch')}</button>{canInvite && <button data-testid="principal-local-open" className="authguard-primary authguard-small" onClick={() => setMode({ invite: null })}><Plus/>{t('registrationInvite')}</button>}</div></div>
      {error && <div className="authguard-error-banner">{error}</div>}
      {!page.items.length ? <div className="authguard-empty"><UserRound/><p>{token ? t('empty') : t('apiToken')}</p></div> : <div className="authguard-principal-table" data-testid="principal-list"><div className="authguard-table-head"><span>{t('principalId')}</span><span>{t('displayName')}</span><span>{t('kind')}</span><span>{t('status')}</span><span/></div>{page.items.map(principal => <div className="authguard-table-row" key={principal.id}><code>{principal.id}</code><strong>{principal.display_name}</strong><span>{principal.kind}</span><span className={`authguard-status authguard-${principal.status.toLowerCase()}`}>{principal.status === 'ACTIVE' ? t('active') : t('disabled')}</span><div className="authguard-row-actions">{canInvite && principal.kind === 'USER' && principal.status === 'ACTIVE' && <button data-testid={`principal-invite-${principal.id}`} title={t('registrationInvite')} onClick={() => setMode({ invite: principal })}><Send/></button>}<button title={principal.status === 'ACTIVE' ? t('disabled') : t('active')} onClick={() => status(principal)}>{principal.status === 'ACTIVE' ? <ToggleRight/> : <ToggleLeft/>}</button><button className="authguard-danger" onClick={() => remove(principal)}><Trash2/></button></div></div>)}</div>}
    </div>
    {mode && mode !== 'federated' && (
      <InvitationDialog principal={mode.invite} token={token} onClose={() => setMode(null)} onCreated={load}/>
    )}
    {mode === 'federated' && (
      <FederatedDialog token={token} onClose={() => setMode(null)} onCreated={async () => { setMode(null); await load() }}/>
    )}
  </section>
}

function InvitationDialog({ principal, token, onClose, onCreated }: { principal: Principal | null; token: string; onClose: () => void; onCreated: () => Promise<void> }) {
  const { t } = useI18n()
  const [email, setEmail] = useState(''); const [displayName, setDisplayName] = useState(principal?.display_name || '')
  const [expiresAt, setExpiresAt] = useState(0)
  const [link, setLink] = useState(''); const [error, setError] = useState(''); const [busy, setBusy] = useState(false)
  async function submit(event: FormEvent) {
    event.preventDefault(); setBusy(true); setError('')
    try {
      const invitation = await control<{ invitation_url: string; expires_at: number }>('/api/v1/principal-invitations', token, {
        method: 'POST', body: JSON.stringify({ email, display_name: displayName, ...(principal ? { principal_id: principal.id } : {}) }),
      })
      setExpiresAt(invitation.expires_at); setLink(invitation.invitation_url); await onCreated()
    } catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')) }
    finally { setBusy(false) }
  }
  return <div className="authguard-modal-backdrop"><form className="authguard-modal authguard-narrow" onSubmit={submit}>
    <header><h3>{t('registrationInvite')}</h3><button type="button" onClick={onClose}><X/></button></header>
    {link ? <><p>{t('registrationInviteHint')}</p><time dateTime={new Date(expiresAt * 1000).toISOString()}>{new Date(expiresAt * 1000).toLocaleString()}</time><input data-testid="principal-invitation-link" className="authguard-invitation-link" value={link} readOnly onFocus={event => event.target.select()}/></> : <>
      <label>{t('registrationEmail')}<input data-testid="principal-local-login" type="email" autoComplete="email" value={email} onChange={event => setEmail(event.target.value)} required/></label>
      <label>{t('displayName')}<input data-testid="principal-local-display-name" readOnly={!!principal} maxLength={256} value={displayName} onChange={event => setDisplayName(event.target.value)} required/></label>
    </>}
    {error && <div className="authguard-error-banner">{error}</div>}
    <footer><button type="button" onClick={onClose}>{t('cancel')}</button>{link ? <button type="button" className="authguard-primary" onClick={() => void navigator.clipboard.writeText(link)}>{t('registrationCopy')}</button> : <button data-testid="principal-local-submit" className="authguard-primary" disabled={busy}>{t('registrationInvite')}</button>}</footer>
  </form></div>
}

function FederatedDialog({ token, onClose, onCreated }: { token: string; onClose: () => void; onCreated: () => Promise<void> }) {
  const { t } = useI18n(); const [text, setText] = useState(''); const [results, setResults] = useState<Projection[]>([]); const [principalId, setPrincipalId] = useState(''); const [selected, setSelected] = useState<Projection | null>(null); const [error, setError] = useState(''); const [busy, setBusy] = useState(false)
  async function search(event: FormEvent) { event.preventDefault(); setBusy(true); setError(''); try { const page = await control<{ principals: Projection[] }>('/api/v1/principal-discovery/search', token, { method: 'POST', body: JSON.stringify({ text, kinds: ['USER'], provider_ids: [], per_provider_limit: 20, cursors: {} }) }); setResults(page.principals) } catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')) } finally { setBusy(false) } }
  async function materialize() { if (!selected) return; setBusy(true); setError(''); try { await control('/api/v1/principal-discovery/materialize', token, { method: 'POST', body: JSON.stringify({ ...(principalId ? { principal_id: principalId } : {}), reference: selected.reference }) }); await onCreated() } catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')); setBusy(false) } }
  return <div className="authguard-modal-backdrop"><div className="authguard-modal"><header><div><span className="authguard-eyebrow">FEDERATED DISCOVERY</span><h3>{t('federatedSearch')}</h3></div><button onClick={onClose}><X/></button></header><form className="authguard-inline-search" onSubmit={search}><input data-testid="principal-federated-query" value={text} onChange={event => setText(event.target.value)} required placeholder={t('search')}/><button data-testid="principal-federated-search" className="authguard-primary" disabled={busy}><Search/></button></form><div className="authguard-discovery-list" data-testid="principal-federated-results">{results.map(result => <button className={selected === result ? 'authguard-selected' : ''} onClick={() => { setSelected(result); setPrincipalId('') }} key={`${result.reference.issuer}:${result.reference.external_id}`}><strong>{result.display_name}</strong><span>{result.email || result.username || result.reference.external_id}</span><small>{result.reference.provider_id}</small></button>)}</div>{selected && <label>{t('principalId')}<input data-testid="principal-federated-id" value={principalId} onChange={event => setPrincipalId(event.target.value)}/></label>}{error && <div className="authguard-error-banner">{error}</div>}<footer><button onClick={onClose}>{t('cancel')}</button><button data-testid="principal-federated-materialize" className="authguard-primary" disabled={!selected || busy} onClick={materialize}>{t('materialize')}</button></footer></div></div>
}
