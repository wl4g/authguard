import { employee } from '../core/api'

export type ResourceFilter = { table: string; field_map: Record<string, string> }
export type PolicyStatement = { effect: 'ALLOW' | 'DENY'; conditions?: Record<string, unknown> }
export type EntitlementDefinition = { urn: string; scope: string; method?: string; statements?: PolicyStatement[]; resource_mapping?: ResourceFilter }
export type PolicyRequestConfig = { allow_permanent: boolean; max_duration_seconds?: number | null }
export type RequestableRole = { id: string; project: string; name: string; version: number; request_config: PolicyRequestConfig }
export type EntitlementCatalog = { service: string; entitlement: EntitlementDefinition[]; project_requests: Record<string, PolicyRequestConfig>; requestable_roles: RequestableRole[] }
export type EntitlementRequest = { id: string; principal_id: string; principal_name?: string; service: string | null; project: string; role_id: string | null; policy_urn?: string | null; resource_urn?: string | null; duration_seconds: number | null; scope: string; reason: string; status: 'PENDING' | 'APPROVED' | 'REJECTED' | 'CANCELLED'; reviewer_id: string | null; review_note: string; created_at: number; decided_at: number | null }
export type EntitlementGrant = { id: string; principal_id: string; service: string | null; project: string; role_id: string | null; expires_at: number | null; scope: string; granted_by: string; created_at: number }
export type RequestPage = { items: EntitlementRequest[]; next_cursor: string | null }
export type Employee = { principal_id: string; display_name: string; is_approver: boolean }

export function entitlement<T>(path: string, token: string, method = 'GET', body?: unknown) {
  return employee<T>(`/api/v1/entitlement${path}`, token, { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
}
