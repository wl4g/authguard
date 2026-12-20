import { Braces, Pencil, Plus, RefreshCw, Trash2, X } from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useApi } from '../core/ApiContext'
import { control } from '../core/api'
import { useI18n } from '../shared/i18n'

type Resource = Record<string, unknown>
type Collection = { policy_revision: number; total: number; items: Resource[] }
type ResourceType = 'published' | 'actions' | 'roles' | 'role-bindings'

const definitions: Record<ResourceType, { id: string; initial: Resource }> = {
  published: { id: 'scope', initial: { scope: '', urn: '' } },
  actions: { id: 'identifier', initial: { scope: '', urn: '', method: 'GET' } },
  roles: { id: 'id', initial: { name: '', policy_ids: [] } },
  'role-bindings': { id: 'id', initial: { principal_id: '', role_id: '' } },
}

function policyDefinition(resource: Resource): Resource {
  const definition = { ...resource }
  for (const field of ['id', 'granted_by', 'granted_at']) delete definition[field]
  return definition
}

function policyChanges(resource: Resource): Resource {
  const definition = policyDefinition(resource)
  for (const field of ['scope', 'urn', 'method', 'version']) delete definition[field]
  return definition
}

export function PolicyPage() {
  const { t } = useI18n(); const { token } = useApi()
  const [type, setType] = useState<ResourceType>('actions')
  const [collection, setCollection] = useState<Collection>({ policy_revision: 0, total: 0, items: [] })
  const [editing, setEditing] = useState<Resource | null>(null)
  const [error, setError] = useState(''); const [busy, setBusy] = useState(false)
  const authguard_latest_request = useRef(0)
  const authguard_active_scope = useRef<{ type: ResourceType; token: string } | null>(null)
  const authguard_is_current = useCallback(() => authguard_active_scope.current?.type === type && authguard_active_scope.current.token === token, [type, token])
  const definition = definitions[type]
  const published = type === 'published'
  const load = useCallback(async () => {
    if (!authguard_is_current()) return
    const authguard_request = ++authguard_latest_request.current
    if (!token) {
      setCollection({ policy_revision: 0, total: 0, items: [] })
      setEditing(null); setError(''); setBusy(false)
      return
    }
    setBusy(true); setError('')
    try {
      const authguard_result = published
        ? await control<{ policies: Resource[] }>('/api/v1/policy?published=true', token)
            .then(result => ({ policy_revision: 0, total: result.policies.length, items: result.policies }))
        : await control<Collection>('/api/v1/' + type, token)
      if (authguard_request === authguard_latest_request.current) setCollection(authguard_result)
    } catch (cause) {
      if (authguard_request === authguard_latest_request.current) setError(cause instanceof Error ? cause.message : t('apiError'))
    } finally { if (authguard_request === authguard_latest_request.current) setBusy(false) }
  }, [authguard_is_current, published, token, type, t])
  useEffect(() => {
    authguard_active_scope.current = { type, token }
    void load()
    return () => { authguard_active_scope.current = null; authguard_latest_request.current += 1 }
  }, [load, token, type])
  const labels = useMemo<Record<ResourceType, string>>(() => ({ published: t('publishedPolicies'), actions: t('actions'), roles: t('roles'), 'role-bindings': t('bindings') }), [t])

  async function publish(resource: Resource) {
    await control('/api/v1/policy', token, {
      method: 'PUT',
      body: JSON.stringify({
        schemaVersion: 'v1',
        kind: 'Policy',
        policyVersion: 'v1',
        metadata: { name: 'dashboard-policy-v1', description: 'Policy published from the AuthGuard dashboard.' },
        data: { policies: [policyDefinition(resource)] },
      }),
    })
    if (authguard_is_current()) { setEditing(null); await load() }
  }

  async function save(resource: Resource, original: Resource | null) {
    const identifier = published || type === 'actions' ? 'scope' : type === 'roles' ? 'name' : 'principal_id'
    if (!(published && original) && !resource[identifier]) throw new Error(`${identifier}: ${t('authguard_required_field')}`)
    if (published) {
      const revision = original ? {
        scope: original.scope,
        urn: original.urn,
        method: original.method,
        version: Number(original.version) + 1,
      } : {}
      await publish({ ...resource, ...revision })
      return
    }
    const previous = type === 'actions' ? original?.definition as Resource | undefined : original
    const body = policyDefinition(resource)
    if (previous && (type === 'actions' || type === 'roles')) body.version = Number(previous.version) + 1
    const id = original?.id ?? original?.[definition.id]
    await control(`/api/v1/${type}${id ? `/${encodeURIComponent(String(id))}` : ''}`, token, {
      method: original ? 'PUT' : 'POST', body: JSON.stringify(body),
    })
    if (authguard_is_current()) { setEditing(null); await load() }
  }
  async function remove(resource: Resource) {
    if (!confirm(`${t(published ? 'disabled' : 'remove')} ${String(resource[definition.id])}?`)) return
    try {
      if (published) {
        await publish({ ...resource, active: false })
        return
      }
      await control(`/api/v1/${type}/${encodeURIComponent(String(resource.id ?? resource[definition.id]))}`, token, { method: 'DELETE' })
      if (authguard_is_current()) await load()
    } catch (cause) { if (authguard_is_current()) setError(cause instanceof Error ? cause.message : t('apiError')) }
  }

  return <section>
    <div className="authguard-page-heading authguard-compact"><div><span className="authguard-eyebrow">PAP / CAS</span><h1>{t('policy')}</h1>{!published && <p>{t('revision')} {collection.policy_revision}</p>}</div><button className="authguard-icon-button" onClick={load}><RefreshCw className={busy ? 'authguard-spin' : ''}/></button></div>
    <div className="authguard-tabbar">{(Object.keys(definitions) as ResourceType[]).map(item => <button data-testid={`policy-tab-${item}`} className={type === item ? 'authguard-active' : ''} onClick={() => {
      if (item !== type) {
        authguard_active_scope.current = null
        authguard_latest_request.current += 1
        setCollection({ policy_revision: 0, total: 0, items: [] })
        setEditing(null); setError('')
        setType(item)
      }
    }} key={item}>{labels[item]}</button>)}</div>
    <div className="authguard-data-card">
      <div className="authguard-data-toolbar"><span>{collection.total} {labels[type].toLowerCase()}</span><button data-testid="policy-create" className="authguard-primary authguard-small" disabled={!token} onClick={() => setEditing({ ...definition.initial })}><Plus/>{t('add')}</button></div>
      {error && <div className="authguard-error-banner">{error}</div>}
      {!collection.items.length ? <div className="authguard-empty"><Braces/><p>{token ? t('empty') : t('apiToken')}</p></div> : <div className="authguard-resource-list">{collection.items.map(resource => {
        const id = String(resource[definition.id])
        if (published) {
          const urn = String(resource.urn)
          const statements = Array.isArray(resource.statements) ? resource.statements : []
          const complex = statements.length > 1 || statements.some(statement => statement.effect === 'DENY' || Object.values(statement.conditions || {}).some(value => Array.isArray(value) ? value.length : value != null))
          const business = urn.split(':', 6)[3] !== 'authguard'
          const latest = !collection.items.some(other => other.urn === resource.urn && other.scope === resource.scope && Number(other.version) > Number(resource.version))
          return <article key={`${id}:${urn}:${resource.version}`} data-testid="published-policy">
            <div><strong>{id}</strong><p>{[resource.method, resource.description].filter(Boolean).join(' · ')}</p></div>
            <code>{urn}</code>
            <div><small>{t('revision')} {String(resource.version)} · {t(resource.active ? 'active' : 'disabled')}</small>
              {complex && <details><summary>{t('policyStatements')}</summary><pre>{JSON.stringify(statements, null, 2)}</pre></details>}
              {business && <div className="authguard-row-actions">
                {latest && <button title={t('edit')} onClick={() => setEditing(resource)}><Pencil/></button>}
                {resource.active === true && <button title={t('disabled')} className="authguard-danger" onClick={() => remove(resource)}><Trash2/></button>}
              </div>}
            </div>
          </article>
        }
        const action = type === 'actions' ? resource.definition as Resource | undefined : undefined
        const system = typeof action?.urn === 'string' && action.urn.split(':', 6)[3] === 'authguard'
        return <article key={String(resource.id ?? id)}>
          <div><strong>{id}</strong><p>{resource.description as string || resource.name as string || resource.role_id as string || '—'}</p></div>
          <code>{action ? String(action.urn) : JSON.stringify(resource)}</code>
          {!system && <div className="authguard-row-actions"><button onClick={() => setEditing(resource)}><Pencil/></button><button className="authguard-danger" onClick={() => remove(resource)}><Trash2/></button></div>}
        </article>
      })}</div>}
    </div>
    {editing && <JsonDialog title={`${collection.items.includes(editing) ? t('edit') : t('add')} ${labels[type]}`}
      value={published && collection.items.includes(editing) ? policyChanges(editing) : policyDefinition(type === 'actions' && editing.definition ? editing.definition as Resource : editing)}
      onClose={() => setEditing(null)}
      onSave={resource => save(resource, collection.items.includes(editing) ? editing : null)}/>}
  </section>
}

function JsonDialog({ title, value, onClose, onSave }: { title: string; value: Resource; onClose: () => void; onSave: (value: Resource) => Promise<void> }) {
  const { t } = useI18n(); const [text, setText] = useState(() => JSON.stringify(value, null, 2)); const [error, setError] = useState(''); const [busy, setBusy] = useState(false)
  async function submit() { setBusy(true); setError(''); try { await onSave(JSON.parse(text) as Resource) } catch (cause) { setError(cause instanceof Error ? cause.message : t('apiError')); setBusy(false) } }
  return <div className="authguard-modal-backdrop"><div className="authguard-modal"><header><div><span className="authguard-eyebrow">JSON RESOURCE</span><h3>{title}</h3></div><button onClick={onClose}><X/></button></header><label>{t('json')}<textarea data-testid="policy-json" rows={17} spellCheck={false} value={text} onChange={event => setText(event.target.value)}/></label>{error && <div className="authguard-error-banner">{error}</div>}<footer><button onClick={onClose}>{t('cancel')}</button><button data-testid="policy-save" className="authguard-primary" disabled={busy} onClick={submit}>{t('save')}</button></footer></div></div>
}
