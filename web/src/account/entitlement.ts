import { employee } from '../core/api'

export type ResourceFilter = { table: string; field_map: Record<string, string> }
export type EntitlementDefinition = { urn: string; scope: string; method?: string; conditions?: Record<string, unknown>; resource_filter?: ResourceFilter }
export type EntitlementCatalog = { service: string; entitlement: EntitlementDefinition[] }
export type EntitlementRequest = { id: string; principal_id: string; principal_name?: string; scope: string; reason: string; status: 'PENDING' | 'APPROVED' | 'REJECTED' | 'CANCELLED'; reviewer_id: string | null; review_note: string; created_at: number; decided_at: number | null }
export type EntitlementGrant = { id: string; principal_id: string; scope: string; granted_by: string; created_at: number }
export type RequestPage = { items: EntitlementRequest[]; next_cursor: string | null }
export type Employee = { principal_id: string; display_name: string; is_approver: boolean }

export function entitlement<T>(path: string, token: string, method = 'GET', body?: unknown) {
  return employee<T>(`/api/v1/entitlement${path}`, token, { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
}
