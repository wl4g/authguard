import { Fingerprint, RefreshCw, UserRound } from 'lucide-react'
import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { useAuth } from '../core/AuthContext'
import { useI18n, type MessageKey } from '../shared/i18n'
import * as profileMenu from '../shared/authguard_profile_menu'
import { SecurityPage } from './SecurityPage'
import { entitlement, type Employee, type EntitlementGrant, type EntitlementRequest, type EntitlementUrn, type RequestPage } from './entitlements'

export function ProfilePage({ authguard_embedded = false }: { authguard_embedded?: boolean }) {
  const { authentication } = useAuth()
  const { t } = useI18n()
  const token = authentication?.accessToken || ''
  const [tab, setTab] = useState<'resources' | 'security' | 'approvals'>('resources')
  const [me, setMe] = useState<Employee | null>(null)
  const [nodes, setNodes] = useState<EntitlementUrn[]>([])
  const [grants, setGrants] = useState<EntitlementGrant[]>([])
  const [managedGrants, setManagedGrants] = useState<EntitlementGrant[]>([])
  const [requests, setRequests] = useState<RequestPage>({ items: [], next_cursor: null })
  const [approvals, setApprovals] = useState<RequestPage>({ items: [], next_cursor: null })
  const [selected, setSelected] = useState('')
  const [reason, setReason] = useState('')
  const [target, setTarget] = useState('')
  const [grantUrn, setGrantUrn] = useState('')
  const [notes, setNotes] = useState<Record<string, string>>({})
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [loaded, setLoaded] = useState(false)
  const generation = useRef(0)

  const load = useCallback(async () => {
    const current = ++generation.current
    setError('')
    try {
      const employee = await entitlement<Employee>('/me', token)
      const [catalog, currentGrants, history, pending, allGrants] = await Promise.all([
        entitlement<{ urns: EntitlementUrn[] }>('/catalog', token),
        entitlement<EntitlementGrant[]>('/grants', token),
        entitlement<RequestPage>('/requests', token),
        employee.is_approver ? entitlement<RequestPage>('/approvals', token) : { items: [], next_cursor: null },
        employee.is_approver ? entitlement<EntitlementGrant[]>('/managed-grants', token) : [],
      ])
      if (current !== generation.current) return
      setMe(employee); setNodes(catalog.urns); setGrants(currentGrants); setRequests(history)
      setApprovals(pending); setManagedGrants(allGrants); setLoaded(true)
    } catch (cause) { if (current === generation.current) setError(cause instanceof Error ? cause.message : t('apiError')) }
  }, [token, t])
  useEffect(() => { void load(); return () => { generation.current++ } }, [load])

  async function mutate(path: string, method: string, body?: unknown) {
    setBusy(true); setError('')
    try { await entitlement(path, token, method, body); setSelected(''); setReason(''); await load() }
    catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')) }
    finally { setBusy(false) }
  }
  async function more(kind: 'requests' | 'approvals') {
    const page = kind === 'requests' ? requests : approvals
    if (!page.next_cursor) return
    setBusy(true); setError('')
    try {
      const next = await entitlement<RequestPage>(`/${kind}?before_id=${encodeURIComponent(page.next_cursor)}`, token)
      const update = kind === 'requests' ? setRequests : setApprovals
      update(previous => ({ items: [...previous.items, ...next.items], next_cursor: next.next_cursor }))
    } catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')) }
    finally { setBusy(false) }
  }
  function name(urn: string) { return nodes.find(node => node.urn === urn)?.name || urn }
  function tree(parent: string | null): ReactNode {
    return <ul className="authguard-resource-tree">{nodes.filter(node => node.parent_urn === parent).map(node => <li key={node.urn}>
      <label className={node.enabled ? '' : 'authguard-resource-disabled'} title={node.urn}>
        {node.requestable ? <input type="radio" name="authguard-resource" data-testid="entitlement-resource" value={node.urn} checked={selected === node.urn} disabled={!node.enabled || busy} onChange={() => setSelected(node.urn)}/> : <span className="authguard-resource-branch" aria-hidden="true"/>}
        <span>{node.name}</span>
      </label>{tree(node.urn)}
    </li>)}</ul>
  }
  const status = (request: EntitlementRequest) => t(`entitlement${request.status}` as MessageKey)
  return <div className="authguard-profile-page" data-testid="profile-page" data-embedded={authguard_embedded}>
    {!authguard_embedded && <header className="authguard-account-security-header"><div className="authguard-visual-brand"><Fingerprint/><b>{t('product')}</b></div><profileMenu.authguard_profile_menu/></header>}
    <main className="authguard-profile-content">
      <div className="authguard-profile-title"><div><span className="authguard-eyebrow"><UserRound size={16}/>{t('profile')}</span><h1>{me?.display_name || t('profile')}</h1><code>{authentication?.principal.principalId}</code></div><button type="button" disabled={busy} aria-label={t('refresh')} onClick={() => void load()}><RefreshCw size={16}/></button></div>
      <div className="authguard-tabbar" role="tablist" aria-label={t('profile')}>
        {(['resources', 'security', ...(me?.is_approver ? ['approvals'] : [])] as const).map(value => <button key={value} type="button" role="tab" aria-selected={tab === value} className={tab === value ? 'authguard-active' : ''} data-testid={`profile-${value}`} onClick={() => setTab(value as typeof tab)}>{t(value === 'resources' ? 'resourceAccess' : value === 'security' ? 'accountSecurity' : 'accessApprovals')}</button>)}
      </div>
      {error && <div className="authguard-error-banner" role="alert">{error}</div>}
      {tab === 'security' ? <SecurityPage authguard_embedded/> : !loaded ? <p role="status">{error ? t('entitlementsUnavailable') : t('connecting')}</p> : tab === 'resources' ? <>
        <p>{t('entitlementsHint')}</p>
        <div className="authguard-profile-columns">
          <section className="authguard-panel"><h2>{t('requestResources')}</h2>
            <form onSubmit={(event: FormEvent) => { event.preventDefault(); void mutate('/requests', 'POST', { resource_urn: selected, reason }) }}>
              <fieldset className="authguard-resource-fieldset"><legend>{t('resourceCatalog')}</legend>{tree(null)}</fieldset>
              <label>{t('requestReason')}<textarea data-testid="entitlement-reason" maxLength={1024} value={reason} onChange={event => setReason(event.target.value)} required/></label>
              <button type="submit" className="authguard-primary" data-testid="entitlement-submit" disabled={busy || !selected || !reason.trim()}>{t('submitRequest')}</button>
            </form>
          </section>
          <section className="authguard-panel"><h2>{t('currentResources')}</h2>{grants.length ? <ul className="authguard-entitlement-list">{grants.map(grant => <li key={grant.id}><b>{name(grant.resource_urn)}</b><code>{grant.resource_urn}</code></li>)}</ul> : <p>{t('noResourceGrants')}</p>}</section>
        </div>
        <section className="authguard-panel"><h2>{t('requestHistory')}</h2>{requests.items.length ? <ul className="authguard-entitlement-list">{requests.items.map(request => <li key={request.id} data-testid="entitlement-history"><div><b>{name(request.resource_urn)}</b><span className="authguard-status-pill">{status(request)}</span></div><p>{request.reason}</p>{request.review_note && <p>{request.review_note}</p>}<small>{new Date(request.created_at * 1000).toLocaleString()}</small>{request.status === 'PENDING' && <button type="button" disabled={busy} onClick={() => void mutate(`/requests/${request.id}`, 'DELETE')}>{t('withdrawRequest')}</button>}</li>)}</ul> : <p>{t('noRequests')}</p>}{requests.next_cursor && <button disabled={busy} onClick={() => void more('requests')}>{t('loadMore')}</button>}</section>
      </> : <>
        <section className="authguard-panel"><h2>{t('accessApprovals')}</h2>{approvals.items.length ? <ul className="authguard-entitlement-list">{approvals.items.map(request => <li key={request.id} data-testid="entitlement-approval"><b>{name(request.resource_urn)}</b><span>{request.principal_name || request.principal_id}</span><code>{request.principal_id}</code><p>{request.reason}</p><label>{t('reviewNote')}<input data-testid="entitlement-review-note" maxLength={1024} value={notes[request.id] || ''} onChange={event => setNotes(previous => ({ ...previous, [request.id]: event.target.value }))}/></label><div className="authguard-entitlement-actions"><button className="authguard-primary" disabled={busy || request.principal_id === me?.principal_id} onClick={() => void mutate(`/requests/${request.id}/decision`, 'POST', { approved: true, note: notes[request.id] || '' })}>{t('approveRequest')}</button><button disabled={busy || !notes[request.id]?.trim() || request.principal_id === me?.principal_id} onClick={() => void mutate(`/requests/${request.id}/decision`, 'POST', { approved: false, note: notes[request.id] || '' })}>{t('rejectRequest')}</button></div></li>)}</ul> : <p>{t('noPendingApprovals')}</p>}{approvals.next_cursor && <button disabled={busy} onClick={() => void more('approvals')}>{t('loadMore')}</button>}</section>
        <section className="authguard-panel"><h2>{t('manageResourceGrants')}</h2><form className="authguard-entitlement-grant-form" onSubmit={event => { event.preventDefault(); void mutate('/grants', 'POST', { principal_id: target, resource_urn: grantUrn }) }}><label>{t('principalId')}<input data-testid="entitlement-grant-principal" value={target} onChange={event => setTarget(event.target.value)} required/></label><label>{t('resourceCatalog')}<select data-testid="entitlement-grant-resource" value={grantUrn} onChange={event => setGrantUrn(event.target.value)} required><option value="">{t('selectResource')}</option>{nodes.filter(node => node.enabled).map(node => <option key={node.urn} value={node.urn}>{node.name}</option>)}</select></label><button type="submit" className="authguard-primary" disabled={busy || !target || !grantUrn}>{t('grantResource')}</button></form><ul className="authguard-entitlement-list">{managedGrants.map(grant => <li key={grant.id} data-testid="entitlement-managed-grant"><b>{name(grant.resource_urn)}</b><code>{grant.principal_id}</code><button type="button" disabled={busy} onClick={() => void mutate(`/grants/${grant.id}`, 'DELETE')}>{t('revokeResource')}</button></li>)}</ul></section>
      </>}
    </main>
  </div>
}
