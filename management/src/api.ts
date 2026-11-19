import type { Bootstrap, Policy } from './types'

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(path, { ...options, headers: { 'Content-Type': 'application/json', ...options?.headers } })
  if (!response.ok) {
    const body = await response.json().catch(() => ({ error: `HTTP ${response.status}` }))
    throw new Error(body.error || `HTTP ${response.status}`)
  }
  return response.json()
}

export const api = {
  bootstrap: () => request<Bootstrap>('/api/bootstrap'),
  updatePolicy: (id: string, patch: Partial<Pick<Policy, 'enabled' | 'action'>>) => request<Policy>(`/api/policies/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),
  resolveIncident: (id: string) => request(`/api/incidents/${id}/resolve`, { method: 'POST', body: '{}' }),
}
