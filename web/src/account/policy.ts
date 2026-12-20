import { employee } from '../core/api'

export type ResourceFilter = { selector?: string; key_map: Record<string, string> }
export type PolicyStatement = { effect: 'ALLOW' | 'DENY'; conditions?: Record<string, unknown> }
export type PolicyDefinition = { urn: string; scope: string; method?: string; statements?: PolicyStatement[]; resource_filter?: ResourceFilter }
export type PolicyRequestConfig = { allow_permanent: boolean; max_duration_seconds?: number | null }
export type RequestableRole = { id: string; name: string; version: number; request_config: PolicyRequestConfig }
export type PolicyCatalog = { policies: PolicyDefinition[]; request_config: PolicyRequestConfig; requestable_roles: RequestableRole[] }
export type PolicyBindingRequest = { id: string; principal_id: string; principal_name?: string; service: string | null; role_id: string | null; policy_urn?: string | null; resource_urn?: string | null; duration_seconds: number | null; scope: string; reason: string; status: 'PENDING' | 'APPROVED' | 'REJECTED' | 'CANCELLED'; reviewer_id: string | null; review_note: string; created_at: number; decided_at: number | null }
export type PolicyBinding = { id: string; principal_id: string; service: string | null; role_id: string | null; expires_at: number | null; scope: string; granted_by: string; created_at: number }
export type RequestPage = { items: PolicyBindingRequest[]; next_cursor: string | null }
export type Employee = { principal_id: string; display_name: string; is_approver: boolean }

export function policy<T>(path: string, token: string, method = 'GET', body?: unknown) {
  return employee<T>(`/api/v1/policy${path}`, token, { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
}
