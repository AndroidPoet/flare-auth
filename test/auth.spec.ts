import { env } from 'cloudflare:test'
import { beforeEach, describe, expect, it } from 'vitest'
import { authRequest, cookieValue, resetDb, testAuth } from './helpers'

beforeEach(async () => {
  await resetDb()
})

describe('sign-up', () => {
  it('creates a user and sets a session cookie', async () => {
    const auth = testAuth()
    const response = await auth.handler(
      authRequest('/sign-up/email', {
        method: 'POST',
        body: JSON.stringify({ email: 'Ada@Example.com', password: 'password123', name: 'Ada' }),
      }),
    )
    expect(response.status).toBe(200)
    const body = (await response.json()) as { user: { email: string; name: string }; token: string }
    expect(body.user.email).toBe('ada@example.com')
    expect(body.user.name).toBe('Ada')
    expect(body.token).toBeTruthy()
    expect(cookieValue(response, 'flare_session')).toBe(body.token)
  })

  it('rejects duplicate emails', async () => {
    const auth = testAuth()
    const make = () =>
      auth.handler(
        authRequest('/sign-up/email', {
          method: 'POST',
          body: JSON.stringify({ email: 'dup@example.com', password: 'password123' }),
        }),
      )
    expect((await make()).status).toBe(200)
    const second = await make()
    expect(second.status).toBe(409)
    const body = (await second.json()) as { error: { code: string } }
    expect(body.error.code).toBe('USER_EXISTS')
  })

  it('rejects weak passwords and bad emails', async () => {
    const auth = testAuth()
    const weak = await auth.handler(
      authRequest('/sign-up/email', {
        method: 'POST',
        body: JSON.stringify({ email: 'a@b.co', password: 'short' }),
      }),
    )
    expect(weak.status).toBe(400)
    const badEmail = await auth.handler(
      authRequest('/sign-up/email', {
        method: 'POST',
        body: JSON.stringify({ email: 'not-an-email', password: 'password123' }),
      }),
    )
    expect(badEmail.status).toBe(400)
  })
})

describe('sign-in', () => {
  it('signs in with correct credentials and rejects wrong ones', async () => {
    const auth = testAuth()
    await auth.api.signUpEmail({ email: 'user@example.com', password: 'password123' })

    const ok = await auth.handler(
      authRequest('/sign-in/email', {
        method: 'POST',
        body: JSON.stringify({ email: 'user@example.com', password: 'password123' }),
      }),
    )
    expect(ok.status).toBe(200)

    const bad = await auth.handler(
      authRequest('/sign-in/email', {
        method: 'POST',
        body: JSON.stringify({ email: 'user@example.com', password: 'wrong-password' }),
      }),
    )
    expect(bad.status).toBe(401)

    const unknown = await auth.handler(
      authRequest('/sign-in/email', {
        method: 'POST',
        body: JSON.stringify({ email: 'nobody@example.com', password: 'password123' }),
      }),
    )
    expect(unknown.status).toBe(401)
  })
})

describe('session', () => {
  it('validates via cookie and bearer token, then revokes on sign-out', async () => {
    const auth = testAuth()
    const { token } = await auth.api.signUpEmail({
      email: 'sess@example.com',
      password: 'password123',
    })

    const viaCookie = await auth.handler(
      authRequest('/session', { headers: { cookie: `flare_session=${token}` } }),
    )
    const cookieBody = (await viaCookie.json()) as { user: { email: string } | null }
    expect(cookieBody.user?.email).toBe('sess@example.com')

    const viaBearer = await auth.handler(
      authRequest('/session', { headers: { authorization: `Bearer ${token}` } }),
    )
    const bearerBody = (await viaBearer.json()) as { user: { email: string } | null }
    expect(bearerBody.user?.email).toBe('sess@example.com')

    const signOut = await auth.handler(
      authRequest('/sign-out', { method: 'POST', headers: { cookie: `flare_session=${token}` } }),
    )
    expect(signOut.status).toBe(200)

    const after = await auth.handler(
      authRequest('/session', { headers: { cookie: `flare_session=${token}` } }),
    )
    const afterBody = (await after.json()) as { user: unknown }
    expect(afterBody.user).toBeNull()
  })

  it('returns null user for garbage tokens', async () => {
    const auth = testAuth()
    const response = await auth.handler(
      authRequest('/session', { headers: { cookie: 'flare_session=garbage-token' } }),
    )
    expect(response.status).toBe(200)
    expect(((await response.json()) as { user: unknown }).user).toBeNull()
  })

  it('rejects expired sessions', async () => {
    const auth = testAuth({ session: { expiresIn: -1 } })
    const { token } = await auth.api.signUpEmail({
      email: 'expired@example.com',
      password: 'password123',
    })
    const result = await testAuth().api.validateToken(token)
    expect(result).toBeNull()
  })

  it('serves cached sessions from KV', async () => {
    const auth = testAuth()
    const { token } = await auth.api.signUpEmail({
      email: 'kv@example.com',
      password: 'password123',
    })
    const first = await auth.api.validateToken(token)
    expect(first?.user.email).toBe('kv@example.com')

    const keys = await env.KV.list({ prefix: 'flare-auth:session:' })
    expect(keys.keys.length).toBe(1)

    // Delete the D1 row; the cached copy should still validate until TTL.
    await env.DB.prepare('DELETE FROM flare_session').run()
    const cached = await auth.api.validateToken(token)
    expect(cached?.user.email).toBe('kv@example.com')
  })

  it('revokeUserSessions kills all sessions for the user', async () => {
    const auth = testAuth({ kv: undefined })
    const { token, user } = await auth.api.signUpEmail({
      email: 'multi@example.com',
      password: 'password123',
    })
    const second = await auth.api.signInEmail({
      email: 'multi@example.com',
      password: 'password123',
    })
    expect(second).not.toBeNull()
    await auth.api.revokeUserSessions(user.id)
    expect(await auth.api.validateToken(token)).toBeNull()
    expect(await auth.api.validateToken(second!.token)).toBeNull()
  })
})

describe('security', () => {
  it('blocks POSTs from untrusted origins', async () => {
    const auth = testAuth()
    const response = await auth.handler(
      authRequest('/sign-up/email', {
        method: 'POST',
        body: JSON.stringify({ email: 'x@y.co', password: 'password123' }),
        origin: 'https://evil.example.com',
      }),
    )
    expect(response.status).toBe(403)
  })

  it('allows POSTs from configured trusted origins', async () => {
    const auth = testAuth({ trustedOrigins: ['https://admin.example.com'] })
    const response = await auth.handler(
      authRequest('/sign-up/email', {
        method: 'POST',
        body: JSON.stringify({ email: 'x@y.co', password: 'password123' }),
        origin: 'https://admin.example.com',
      }),
    )
    expect(response.status).toBe(200)
  })

  it('stores only a hash of the session token in D1', async () => {
    const auth = testAuth()
    const { token } = await auth.api.signUpEmail({
      email: 'hash@example.com',
      password: 'password123',
    })
    const row = await env.DB.prepare('SELECT token_hash FROM flare_session').first<{
      token_hash: string
    }>()
    expect(row?.token_hash).toBeTruthy()
    expect(row?.token_hash).not.toBe(token)
    expect(row?.token_hash).toMatch(/^[0-9a-f]{64}$/)
  })

  it('stores only a PBKDF2 hash of the password', async () => {
    const auth = testAuth()
    await auth.api.signUpEmail({ email: 'pw@example.com', password: 'password123' })
    const row = await env.DB.prepare('SELECT password_hash FROM flare_credential').first<{
      password_hash: string
    }>()
    expect(row?.password_hash.startsWith('pbkdf2-sha256$')).toBe(true)
    expect(row?.password_hash).not.toContain('password123')
  })

  it('404s outside the base path', async () => {
    const auth = testAuth()
    const response = await auth.handler(new Request('https://app.example.com/other'))
    expect(response.status).toBe(404)
  })
})

describe('oauth start', () => {
  it('redirects to the provider with signed state cookie', async () => {
    const auth = testAuth({
      oauth: { google: { clientId: 'gid', clientSecret: 'gsecret' } },
    })
    const response = await auth.handler(
      authRequest('/sign-in/google?redirect=/dashboard', { method: 'GET' }),
    )
    expect(response.status).toBe(302)
    const location = new URL(response.headers.get('location')!)
    expect(location.origin).toBe('https://accounts.google.com')
    expect(location.searchParams.get('client_id')).toBe('gid')
    expect(location.searchParams.get('redirect_uri')).toBe(
      'https://app.example.com/api/auth/callback/google',
    )
    expect(location.searchParams.get('code_challenge_method')).toBe('S256')
    expect(cookieValue(response, 'flare_oauth_state')).toBeTruthy()
  })

  it('404s for unconfigured providers', async () => {
    const auth = testAuth()
    const response = await auth.handler(authRequest('/sign-in/google', { method: 'GET' }))
    expect(response.status).toBe(404)
  })

  it('rejects open-redirect attempts in the redirect param', async () => {
    const auth = testAuth({
      oauth: { google: { clientId: 'gid', clientSecret: 'gsecret' } },
    })
    const response = await auth.handler(
      authRequest('/sign-in/google?redirect=https://evil.example.com', { method: 'GET' }),
    )
    const state = cookieValue(response, 'flare_oauth_state')!
    const payload = JSON.parse(atob(state.split('.')[0]!.replaceAll('-', '+').replaceAll('_', '/')))
    expect(payload.redirect).toBe('/')
  })
})

describe('oauth callback', () => {
  it('rejects a callback with mismatched state', async () => {
    const auth = testAuth({
      oauth: { google: { clientId: 'gid', clientSecret: 'gsecret' } },
    })
    const start = await auth.handler(authRequest('/sign-in/google', { method: 'GET' }))
    const stateCookie = cookieValue(start, 'flare_oauth_state')!

    const callback = await auth.handler(
      authRequest('/callback/google?code=abc&state=wrong-state', {
        method: 'GET',
        headers: { cookie: `flare_oauth_state=${encodeURIComponent(stateCookie)}` },
      }),
    )
    expect(callback.status).toBe(302)
    expect(callback.headers.get('location')).toContain('auth_error=invalid_state')
  })

  it('does not origin-block cross-site form_post callbacks', async () => {
    const auth = testAuth({
      oauth: { google: { clientId: 'gid', clientSecret: 'gsecret' } },
    })
    const callback = await auth.handler(
      authRequest('/callback/google', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: 'code=abc&state=whatever',
        origin: 'https://appleid.apple.com',
      }),
    )
    expect(callback.status).toBe(302)
    expect(callback.headers.get('location')).toContain('auth_error=missing_state')
  })

  it('rejects a callback with no state cookie', async () => {
    const auth = testAuth({
      oauth: { google: { clientId: 'gid', clientSecret: 'gsecret' } },
    })
    const callback = await auth.handler(
      authRequest('/callback/google?code=abc&state=whatever', { method: 'GET' }),
    )
    expect(callback.status).toBe(302)
    expect(callback.headers.get('location')).toContain('auth_error=missing_state')
  })
})
