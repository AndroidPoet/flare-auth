import { env } from 'cloudflare:test'
import schema from '../schema.sql?raw'
import { createAuth, type FlareAuthConfig } from '../src/index'

export async function applySchema(): Promise<void> {
  const statements = schema
    .split('\n')
    .filter((line) => !line.trim().startsWith('--'))
    .join('\n')
    .split(';')
    .map((s) => s.trim())
    .filter((s) => s.length > 0)
  for (const statement of statements) {
    await env.DB.prepare(statement).run()
  }
}

export async function resetDb(): Promise<void> {
  await applySchema()
  for (const table of ['flare_session', 'flare_account', 'flare_credential', 'flare_user']) {
    await env.DB.prepare(`DELETE FROM ${table}`).run()
  }
}

export function testAuth(overrides: Partial<FlareAuthConfig> = {}) {
  return createAuth({
    db: env.DB,
    kv: env.KV,
    secret: 'test-secret-test-secret-test-secret',
    baseUrl: 'https://app.example.com',
    ...overrides,
  })
}

export function authRequest(
  path: string,
  init: RequestInit & { origin?: string | null } = {},
): Request {
  const { origin, ...rest } = init
  const headers = new Headers(rest.headers)
  if (rest.body && !headers.has('content-type')) headers.set('content-type', 'application/json')
  if (origin !== null) headers.set('origin', origin ?? 'https://app.example.com')
  return new Request(`https://app.example.com/api/auth${path}`, { ...rest, headers })
}

export function cookieValue(response: Response, name: string): string | null {
  for (const header of response.headers.getSetCookie()) {
    if (header.startsWith(`${name}=`)) {
      const value = header.slice(name.length + 1).split(';')[0] ?? ''
      return decodeURIComponent(value)
    }
  }
  return null
}
