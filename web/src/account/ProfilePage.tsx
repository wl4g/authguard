import { Fingerprint, RefreshCw, UserRound } from 'lucide-react'
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { useAuth } from '../core/AuthContext'
import { useI18n, type MessageKey } from '../shared/i18n'
import * as profileMenu from '../shared/authguard_profile_menu'
import { SecurityPage } from './SecurityPage'
import { policy, type Employee, type PolicyCatalog, type PolicyDefinition, type PolicyBinding, type PolicyBindingRequest, type PolicyRequestConfig, type RequestableRole, type RequestPage } from './policy'

export function ProfilePage({ authguard_embedded = false }: { authguard_embedded?: boolean }) {
  const { authentication } = useAuth()
  const { t } = useI18n()
  const token = authentication?.accessToken || ''
  const [tab, setTab] = useState<'resources' | 'security' | 'approvals'>('resources')
  const [me, setMe] = useState<Employee | null>(null)
  const [definitions, setDefinitions] = useState<PolicyDefinition[]>([])
  const [grants, setGrants] = useState<PolicyBinding[]>([])
  const [requestableRoles, setRequestableRoles] = useState<RequestableRole[]>([])
  const [requestOptions, setRequestOptions] = useState<PolicyRequestConfig>({ allow_permanent: false })
  const [requests, setRequests] = useState<RequestPage>({ items: [], next_cursor: null })
  const [approvals, setApprovals] = useState<RequestPage>({ items: [], next_cursor: null })
  const [selected, setSelected] = useState('')
  const [reason, setReason] = useState('')
  const [duration, setDuration] = useState('')
  const [notes, setNotes] = useState<Record<string, string>>({})
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [loaded, setLoaded] = useState(false)
  const generation = useRef(0)

  const load = useCallback(async () => {
    const current = ++generation.current
    setError('')
    try {
      const employee = await policy<Employee>('/me', token)
      const [catalog, currentGrants, history, pending] = await Promise.all([
        policy<PolicyCatalog>('/catalog', token),
        policy<PolicyBinding[]>('/grants', token),
        policy<RequestPage>('/requests', token),
        employee.is_approver ? policy<RequestPage>('/approvals', token) : { items: [], next_cursor: null },
      ])
      if (current !== generation.current) return
      setMe(employee); setDefinitions(catalog.policies); setGrants(currentGrants); setRequests(history)
      setApprovals(pending); setRequestOptions(catalog.request_config || { allow_permanent: false }); setRequestableRoles(catalog.requestable_roles || []); setLoaded(true)
    } catch (cause) { if (current === generation.current) setError(cause instanceof Error ? cause.message : t('apiError')) }
  }, [token, t])
  useEffect(() => { void load(); return () => { generation.current++ } }, [load])

  async function mutate(path: string, method: string, body?: unknown) {
    setBusy(true); setError('')
    try { await policy(path, token, method, body); setSelected(''); setReason(''); await load() }
    catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')) }
    finally { setBusy(false) }
  }
  async function more(kind: 'requests' | 'approvals') {
    const page = kind === 'requests' ? requests : approvals
    if (!page.next_cursor) return
    setBusy(true); setError('')
    try {
      const next = await policy<RequestPage>(`/${kind}?before_id=${encodeURIComponent(page.next_cursor)}`, token)
      const update = kind === 'requests' ? setRequests : setApprovals
      update(previous => ({ items: [...previous.items, ...next.items], next_cursor: next.next_cursor }))
    } catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')) }
    finally { setBusy(false) }
  }
  const policyKey = (definition: PolicyDefinition) => `${definition.scope} ${definition.urn}`
  const activeDefinition = definitions.find(definition => policyKey(definition) === selected)
  const selectedService = activeDefinition?.urn.split(':', 6)[3]
  const activeRole = requestableRoles.find(role => role.id === selected)
  const selectedOptions = activeRole?.request_config || requestOptions

  function policyFor(scope: string, service: string | null) {
    return definitions.find(definition => {
      const policyService = definition.urn.split(':', 6)[3]
      return definition.scope === scope && service === policyService
    })
  }

  function requestTarget(request: PolicyBindingRequest) {
    const policy = policyFor(request.scope, request.service)
    const urn = request.resource_urn ?? request.policy_urn ?? policy?.urn
    return [request.scope, policy?.method, urn].filter(Boolean).join(' · ')
  }

  function resources() {
    return <ul className="authguard-resource-tree">{definitions.map(definition => {
      const key = policyKey(definition)
      const options = requestOptions
      const requestable = options?.allow_permanent || options?.max_duration_seconds
      const details = definition.statements?.filter(statement =>
        statement.effect !== 'ALLOW' || Object.values(statement.conditions || {}).some(value =>
          Array.isArray(value) ? value.length > 0 : value != null
        )
      )
      return <li key={key}>
        <label title={definition.urn}>
          <input type="radio" name="authguard-resource" data-testid="policy-resource" value={definition.scope} checked={selected === key} disabled={busy || !requestable}
            onChange={() => { setSelected(key); setDuration(options.max_duration_seconds?.toString() || '') }}/>
          <span><b>{definition.scope}</b>{definition.method ? ` · ${definition.method}` : ''} · {definition.urn}</span>
        </label>
        {details?.length ? <details><summary>{t('policyStatements')}</summary><pre>{JSON.stringify(definition.statements, null, 2)}</pre></details> : null}
      </li>
    })}</ul>
  }
  function submitRequest(event: FormEvent) {
    event.preventDefault()
    const target = activeRole
      ? { role_id: activeRole.id }
      : activeDefinition && { service: selectedService, scope: activeDefinition.scope }
    if (target) void mutate('/requests', 'POST', { ...target, reason, duration_seconds: duration ? Number(duration) : null })
  }
  const status = (request: PolicyBindingRequest) => t(`policy${request.status}` as MessageKey)
  return <div className="authguard-profile-page" data-testid="profile-page" data-embedded={authguard_embedded}>
    {!authguard_embedded && <header className="authguard-account-security-header"><div className="authguard-visual-brand"><Fingerprint/><b>{t('product')}</b></div><profileMenu.authguard_profile_menu/></header>}
    <main className="authguard-profile-content">
      <div className="authguard-profile-title"><div><span className="authguard-eyebrow"><UserRound size={16}/>{t('profile')}</span><h1>{me?.display_name || t('profile')}</h1><code>{authentication?.principal.principalId}</code></div><button type="button" disabled={busy} aria-label={t('refresh')} onClick={() => void load()}><RefreshCw size={16}/></button></div>
      <div className="authguard-tabbar" role="tablist" aria-label={t('profile')}>
        {(['resources', 'security', ...(me?.is_approver ? ['approvals'] : [])] as const).map(value => <button key={value} type="button" role="tab" aria-selected={tab === value} className={tab === value ? 'authguard-active' : ''} data-testid={`profile-${value}`} onClick={() => setTab(value as typeof tab)}>{t(value === 'resources' ? 'resourceAccess' : value === 'security' ? 'accountSecurity' : 'accessApprovals')}</button>)}
      </div>
      {error && <div className="authguard-error-banner" role="alert">{error}</div>}
      {tab === 'security' ? <SecurityPage authguard_embedded/> : !loaded ? <p role="status">{error ? t('policyUnavailable') : t('connecting')}</p> : tab === 'resources' ? <>
        <p>{t('policyHint')}</p>
        <div className="authguard-profile-columns">
          <section className="authguard-panel"><h2>{t('requestResources')}</h2>
            <form onSubmit={submitRequest}>
              <fieldset className="authguard-resource-fieldset"><legend>{t('resourceCatalog')}</legend>{resources()}</fieldset>
              {requestableRoles.length > 0 && <fieldset className="authguard-resource-fieldset"><legend>{t('roles')}</legend>
                <ul className="authguard-resource-tree">{requestableRoles.map(role => <li key={role.id}><label>
                  <input type="radio" name="authguard-resource" value={role.id} checked={selected === role.id} disabled={busy}
                    onChange={() => { setSelected(role.id); setDuration(role.request_config.max_duration_seconds?.toString() || '') }}/>
                  <span>{role.name} · {t('revision')} {role.version}</span>
                </label></li>)}</ul>
              </fieldset>}
              {selectedOptions?.max_duration_seconds ? <label>{t('requestDurationSeconds')}
                <input type="number" min={1} max={selectedOptions.max_duration_seconds} value={duration} required={!selectedOptions.allow_permanent} onChange={event => setDuration(event.target.value)}/>
              </label> : null}
              <label>{t('requestReason')}<textarea data-testid="policy-reason" maxLength={1024} value={reason} onChange={event => setReason(event.target.value)} required/></label>
              <button type="submit" className="authguard-primary" data-testid="policy-submit" disabled={busy || !selected || !reason.trim()}>{t('submitRequest')}</button>
            </form>
          </section>
          <section className="authguard-panel"><h2>{t('currentResources')}</h2>{grants.length ? <ul className="authguard-policy-list">{grants.map(grant => <li key={grant.id}><b>{policyFor(grant.scope, grant.service)?.urn || grant.scope}</b><code>{grant.scope}</code></li>)}</ul> : <p>{t('noResourceGrants')}</p>}</section>
        </div>
        <section className="authguard-panel"><h2>{t('requestHistory')}</h2>{requests.items.length ? <ul className="authguard-policy-list">{requests.items.map(request => <li key={request.id} data-testid="policy-history"><div><b>{requestTarget(request)}</b><span className="authguard-status-pill">{status(request)}</span></div><p>{request.reason}</p>{request.review_note && <p>{request.review_note}</p>}<small>{new Date(request.created_at).toLocaleString()}</small>{request.status === 'PENDING' && <button type="button" disabled={busy} onClick={() => void mutate(`/requests/${request.id}`, 'DELETE')}>{t('withdrawRequest')}</button>}</li>)}</ul> : <p>{t('noRequests')}</p>}{requests.next_cursor && <button disabled={busy} onClick={() => void more('requests')}>{t('loadMore')}</button>}</section>
      </> : <>
        <section className="authguard-panel"><h2>{t('accessApprovals')}</h2>{approvals.items.length ? <ul className="authguard-policy-list">{approvals.items.map(request => <li key={request.id} data-testid="policy-approval"><b>{requestTarget(request)}</b><span>{request.principal_name || request.principal_id}</span><code>{request.principal_id}</code><p>{request.reason}</p><label>{t('reviewNote')}<input data-testid="policy-review-note" maxLength={1024} value={notes[request.id] || ''} onChange={event => setNotes(previous => ({ ...previous, [request.id]: event.target.value }))}/></label><div className="authguard-policy-actions"><button className="authguard-primary" disabled={busy || request.principal_id === me?.principal_id} onClick={() => void mutate(`/requests/${request.id}/decision`, 'POST', { approved: true, note: notes[request.id] || '' })}>{t('approveRequest')}</button><button disabled={busy || !notes[request.id]?.trim() || request.principal_id === me?.principal_id} onClick={() => void mutate(`/requests/${request.id}/decision`, 'POST', { approved: false, note: notes[request.id] || '' })}>{t('rejectRequest')}</button></div></li>)}</ul> : <p>{t('noPendingApprovals')}</p>}{approvals.next_cursor && <button disabled={busy} onClick={() => void more('approvals')}>{t('loadMore')}</button>}</section>
      </>}
    </main>
  </div>
}
