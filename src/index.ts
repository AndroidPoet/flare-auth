import { parseCookies, serializeCookie, type CookieOptions } from './core/cookie'
import { hashPassword, verifyPassword } from './core/password'
import { createDb } from './db'
import {
  buildAuthorizationRequest,
  decodeState,
  encodeState,
  exchangeCode,
  type OAuthProvider,
} from './oauth/oauth2'
import { appleProvider, githubProvider, googleProvider } from './oauth/providers'
import { createSessionManager } from './session'
import type {
  FlareAuthConfig,
  OAuthProfile,
  Session,
  SessionWithUser,
  User,
} from './types'

export type {
  AppleOAuthConfig,
  AuthError,
  FlareAuthConfig,
  OAuthClientConfig,
  OAuthProfile,
  ProviderId,
  Session,
  SessionWithUser,
  User,
} from './types'
export { hashPassword, verifyPassword } from './core/password'

const DEFAULT_BASE_PATH = '/api/auth'
const DEFAULT_EXPIRES_IN = 60 * 60 * 24 * 30
const DEFAULT_CACHE_TTL = 60
const DEFAULT_MIN_PASSWORD_LENGTH = 8
const STATE_COOKIE = 'flare_oauth_state'
// Verifying against a real hash when the user doesn't exist keeps sign-in
// timing consistent and avoids an account-enumeration oracle.
const DUMMY_HASH =
  'pbkdf2-sha256$100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  })
}

function errorResponse(status: number, code: string, message: string): Response {
  return json(status, { error: { code, message } })
}

function safeRedirectPath(redirect: string | null): string {
  if (!redirect) return '/'
  if (!redirect.startsWith('/') || redirect.startsWith('//') || redirect.includes('\\')) return '/'
  return redirect
}

export interface Auth {
  /** Handles requests under basePath. Returns 404 JSON for unknown auth routes. */
  handler(request: Request): Promise<Response>
  api: {
    signUpEmail(input: {
      email: string
      password: string
      name?: string
      request?: Request
    }): Promise<{ token: string; user: User; session: Session }>
    signInEmail(input: {
      email: string
      password: string
      request?: Request
    }): Promise<{ token: string; user: User; session: Session } | null>
    getSession(request: Request): Promise<SessionWithUser | null>
    validateToken(token: string): Promise<SessionWithUser | null>
    signOut(request: Request): Promise<void>
    revokeUserSessions(userId: string): Promise<void>
  }
  sessionCookieName: string
  basePath: string
}

export function createAuth(config: FlareAuthConfig): Auth {
  if (!config.db) throw new Error('flare-auth: config.db (D1 binding) is required')
  if (!config.secret || config.secret.length < 16) {
    throw new Error('flare-auth: config.secret must be at least 16 characters')
  }
  if (!config.baseUrl) throw new Error('flare-auth: config.baseUrl is required')

  const baseOrigin = new URL(config.baseUrl).origin
  const basePath = (config.basePath ?? DEFAULT_BASE_PATH).replace(/\/$/, '')
  const trustedOrigins = new Set([baseOrigin, ...(config.trustedOrigins ?? [])])
  const expiresIn = config.session?.expiresIn ?? DEFAULT_EXPIRES_IN
  const cookieName = config.session?.cookieName ?? 'flare_session'
  const cookieSecure = config.session?.cookieSecure ?? baseOrigin.startsWith('https:')
  const minPasswordLength = config.emailPassword?.minPasswordLength ?? DEFAULT_MIN_PASSWORD_LENGTH
  const emailPasswordEnabled = config.emailPassword?.enabled !== false
  const errorRedirect = safeRedirectPath(config.oauth?.errorRedirect ?? '/')

  const db = createDb(config.db)
  const sessions = createSessionManager({
    db,
    kv: config.kv,
    expiresIn,
    cacheTtl: config.session?.cacheTtl ?? DEFAULT_CACHE_TTL,
  })

  const providers = new Map<string, OAuthProvider>()
  if (config.oauth?.google) providers.set('google', googleProvider(config.oauth.google))
  if (config.oauth?.github) providers.set('github', githubProvider(config.oauth.github))
  if (config.oauth?.apple) providers.set('apple', appleProvider(config.oauth.apple))

  function sessionCookie(token: string, maxAge: number): string {
    return serializeCookie(cookieName, token, {
      maxAge,
      secure: cookieSecure,
      sameSite: 'Lax',
    })
  }

  function stateCookie(value: string, provider: OAuthProvider, maxAge: number): string {
    // form_post callbacks are cross-site POSTs, so the state cookie must be
    // SameSite=None for the browser to attach it.
    const options: CookieOptions = {
      maxAge,
      secure: cookieSecure || provider.responseMode === 'form_post',
      sameSite: provider.responseMode === 'form_post' ? 'None' : 'Lax',
      path: basePath,
    }
    return serializeCookie(STATE_COOKIE, value, options)
  }

  function requestMeta(request?: Request): { ip: string | null; userAgent: string | null } {
    if (!request) return { ip: null, userAgent: null }
    return {
      ip: request.headers.get('cf-connecting-ip'),
      userAgent: request.headers.get('user-agent'),
    }
  }

  function tokenFromRequest(request: Request): string | null {
    const cookies = parseCookies(request.headers.get('cookie'))
    const fromCookie = cookies[cookieName]
    if (fromCookie) return fromCookie
    const authz = request.headers.get('authorization')
    if (authz?.toLowerCase().startsWith('bearer ')) return authz.slice(7).trim()
    return null
  }

  function redirectUriFor(provider: OAuthProvider): string {
    return `${baseOrigin}${basePath}/callback/${provider.id}`
  }

  async function signUpEmail(input: {
    email: string
    password: string
    name?: string
    request?: Request
  }): Promise<{ token: string; user: User; session: Session }> {
    const email = input.email.trim().toLowerCase()
    if (!EMAIL_RE.test(email)) throw new AuthApiError(400, 'INVALID_EMAIL', 'Invalid email address')
    if (input.password.length < minPasswordLength) {
      throw new AuthApiError(
        400,
        'WEAK_PASSWORD',
        `Password must be at least ${minPasswordLength} characters`,
      )
    }
    const existing = await db.getUserByEmail(email)
    if (existing) throw new AuthApiError(409, 'USER_EXISTS', 'An account with this email already exists')

    const passwordHash = await hashPassword(input.password)
    const user = await db.createUser({
      email,
      name: input.name?.trim() || null,
      image: null,
      emailVerified: false,
    })
    await db.createCredential(user.id, passwordHash)
    const { token, session } = await sessions.create(user.id, requestMeta(input.request))
    return { token, user, session }
  }

  async function signInEmail(input: {
    email: string
    password: string
    request?: Request
  }): Promise<{ token: string; user: User; session: Session } | null> {
    const email = input.email.trim().toLowerCase()
    const user = await db.getUserByEmail(email)
    const storedHash = user ? await db.getCredential(user.id) : null
    const valid = await verifyPassword(input.password, storedHash ?? DUMMY_HASH)
    if (!user || !storedHash || !valid) return null
    const { token, session } = await sessions.create(user.id, requestMeta(input.request))
    return { token, user, session }
  }

  async function resolveOAuthUser(provider: OAuthProvider, profile: OAuthProfile): Promise<User> {
    const linkedUserId = await db.getAccountUserId(provider.id, profile.id)
    if (linkedUserId) {
      const user = await db.getUserById(linkedUserId)
      if (user) return user
    }

    if (!profile.email) {
      throw new AuthApiError(400, 'NO_EMAIL', `${provider.id} did not provide an email address`)
    }
    const email = profile.email.trim().toLowerCase()
    const existing = await db.getUserByEmail(email)
    if (existing) {
      // Only auto-link when the provider has verified this email; otherwise a
      // provider account could take over an existing local account.
      if (!profile.emailVerified) {
        throw new AuthApiError(
          409,
          'ACCOUNT_LINK_BLOCKED',
          'An account with this email exists; the provider email is unverified',
        )
      }
      await db.createAccount(provider.id, profile.id, existing.id)
      return existing
    }

    const user = await db.createUser({
      email,
      name: profile.name,
      image: profile.image,
      emailVerified: profile.emailVerified,
    })
    await db.createAccount(provider.id, profile.id, user.id)
    return user
  }

  async function handleOAuthStart(provider: OAuthProvider, url: URL): Promise<Response> {
    const redirect = safeRedirectPath(url.searchParams.get('redirect'))
    const { url: authUrl, state } = await buildAuthorizationRequest(
      provider,
      redirectUriFor(provider),
      redirect,
    )
    const stateValue = await encodeState(config.secret, state)
    return new Response(null, {
      status: 302,
      headers: {
        location: authUrl,
        'set-cookie': stateCookie(stateValue, provider, 600),
      },
    })
  }

  async function handleOAuthCallback(provider: OAuthProvider, request: Request): Promise<Response> {
    const url = new URL(request.url)
    let params: URLSearchParams
    if (request.method === 'POST') {
      params = new URLSearchParams(await request.text())
    } else {
      params = url.searchParams
    }

    const fail = (code: string): Response =>
      new Response(null, {
        status: 302,
        headers: {
          location: `${baseOrigin}${errorRedirect}${errorRedirect.includes('?') ? '&' : '?'}auth_error=${code}`,
          'set-cookie': stateCookie('', provider, 0),
        },
      })

    const code = params.get('code')
    const returnedState = params.get('state')
    if (!code || !returnedState) return fail('missing_code')

    const cookies = parseCookies(request.headers.get('cookie'))
    const stateValue = cookies[STATE_COOKIE]
    if (!stateValue) return fail('missing_state')
    const state = await decodeState(config.secret, stateValue)
    if (!state || state.state !== returnedState) return fail('invalid_state')

    let profile: OAuthProfile
    try {
      const tokens = await exchangeCode(provider, code, redirectUriFor(provider), state.codeVerifier)
      profile = await provider.getUserProfile(tokens, params)
    } catch {
      return fail('exchange_failed')
    }

    let user: User
    try {
      user = await resolveOAuthUser(provider, profile)
    } catch (error) {
      return fail(error instanceof AuthApiError ? error.code.toLowerCase() : 'server_error')
    }

    const { token } = await sessions.create(user.id, requestMeta(request))
    const headers = new Headers({ location: `${baseOrigin}${safeRedirectPath(state.redirect)}` })
    headers.append('set-cookie', sessionCookie(token, expiresIn))
    headers.append('set-cookie', stateCookie('', provider, 0))
    return new Response(null, { status: 302, headers })
  }

  async function handler(request: Request): Promise<Response> {
    const url = new URL(request.url)
    if (url.pathname !== basePath && !url.pathname.startsWith(basePath + '/')) {
      return errorResponse(404, 'NOT_FOUND', 'Not an auth route')
    }
    const path = url.pathname.slice(basePath.length)
    const method = request.method

    // OAuth callbacks are legitimate cross-site POSTs (Apple form_post); they
    // are protected by the HMAC-signed state instead of the origin check.
    if (method === 'POST' && !path.startsWith('/callback/')) {
      const origin = request.headers.get('origin')
      if (origin && !trustedOrigins.has(origin)) {
        return errorResponse(403, 'FORBIDDEN_ORIGIN', 'Origin not allowed')
      }
    }

    try {
      if (method === 'POST' && path === '/sign-up/email') {
        if (!emailPasswordEnabled) return errorResponse(404, 'NOT_FOUND', 'Email sign-up is disabled')
        const body = await readJson(request)
        const { token, user, session } = await signUpEmail({
          email: str(body.email),
          password: str(body.password),
          name: typeof body.name === 'string' ? body.name : undefined,
          request,
        })
        return json(
          200,
          { user, session: { expiresAt: session.expiresAt }, token },
          { 'set-cookie': sessionCookie(token, expiresIn) },
        )
      }

      if (method === 'POST' && path === '/sign-in/email') {
        if (!emailPasswordEnabled) return errorResponse(404, 'NOT_FOUND', 'Email sign-in is disabled')
        const body = await readJson(request)
        const result = await signInEmail({
          email: str(body.email),
          password: str(body.password),
          request,
        })
        if (!result) return errorResponse(401, 'INVALID_CREDENTIALS', 'Invalid email or password')
        return json(
          200,
          { user: result.user, session: { expiresAt: result.session.expiresAt }, token: result.token },
          { 'set-cookie': sessionCookie(result.token, expiresIn) },
        )
      }

      if (method === 'POST' && path === '/sign-out') {
        const token = tokenFromRequest(request)
        if (token) await sessions.revoke(token)
        return json(200, { success: true }, { 'set-cookie': sessionCookie('', 0) })
      }

      if (method === 'GET' && path === '/session') {
        const token = tokenFromRequest(request)
        const result = token ? await sessions.validate(token) : null
        if (!result) return json(200, { user: null, session: null })
        return json(200, {
          user: result.user,
          session: { expiresAt: result.session.expiresAt, createdAt: result.session.createdAt },
        })
      }

      const startMatch = path.match(/^\/sign-in\/([a-z0-9-]+)$/)
      if (method === 'GET' && startMatch) {
        const provider = providers.get(startMatch[1] ?? '')
        if (!provider) return errorResponse(404, 'UNKNOWN_PROVIDER', 'Provider not configured')
        return handleOAuthStart(provider, url)
      }

      const callbackMatch = path.match(/^\/callback\/([a-z0-9-]+)$/)
      if ((method === 'GET' || method === 'POST') && callbackMatch) {
        const provider = providers.get(callbackMatch[1] ?? '')
        if (!provider) return errorResponse(404, 'UNKNOWN_PROVIDER', 'Provider not configured')
        return handleOAuthCallback(provider, request)
      }

      return errorResponse(404, 'NOT_FOUND', 'Unknown auth route')
    } catch (error) {
      if (error instanceof AuthApiError) {
        return errorResponse(error.status, error.code, error.message)
      }
      return errorResponse(500, 'INTERNAL_ERROR', 'Internal auth error')
    }
  }

  return {
    handler,
    api: {
      signUpEmail,
      signInEmail,
      async getSession(request) {
        const token = tokenFromRequest(request)
        return token ? sessions.validate(token) : null
      },
      validateToken(token) {
        return sessions.validate(token)
      },
      async signOut(request) {
        const token = tokenFromRequest(request)
        if (token) await sessions.revoke(token)
      },
      revokeUserSessions(userId) {
        return sessions.revokeAllForUser(userId)
      },
    },
    sessionCookieName: cookieName,
    basePath,
  }
}

export class AuthApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message)
    this.name = 'AuthApiError'
  }
}

async function readJson(request: Request): Promise<Record<string, unknown>> {
  try {
    const body = (await request.json()) as unknown
    if (body && typeof body === 'object') return body as Record<string, unknown>
  } catch {
    // fall through
  }
  throw new AuthApiError(400, 'INVALID_BODY', 'Expected a JSON object body')
}

function str(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new AuthApiError(400, 'INVALID_BODY', 'Missing required field')
  }
  return value
}
