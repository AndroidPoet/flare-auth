import type { Context, MiddlewareHandler } from 'hono'
import type { Auth } from './index'
import type { Session, User } from './types'

export interface AuthVariables {
  user: User | null
  session: Session | null
}

/**
 * Populates c.get('user') / c.get('session') for downstream handlers.
 *
 * app.use('*', sessionMiddleware((c) => getAuth(c.env)))
 */
export function sessionMiddleware(
  getAuth: (c: Context) => Auth,
): MiddlewareHandler<{ Variables: AuthVariables }> {
  return async (c, next) => {
    const result = await getAuth(c as unknown as Context).api.getSession(c.req.raw)
    c.set('user', result?.user ?? null)
    c.set('session', result?.session ?? null)
    await next()
  }
}

/**
 * Mounts the flare-auth route handler on a Hono app:
 *
 * app.on(['GET', 'POST'], '/api/auth/*', authHandler((c) => getAuth(c.env)))
 */
export function authHandler(getAuth: (c: Context) => Auth) {
  return (c: Context) => getAuth(c).handler(c.req.raw)
}

/** Returns 401 JSON when no valid session is present. Requires sessionMiddleware first. */
export function requireAuth(): MiddlewareHandler<{ Variables: AuthVariables }> {
  return async (c, next) => {
    if (!c.get('user')) {
      return c.json({ error: { code: 'UNAUTHORIZED', message: 'Authentication required' } }, 401)
    }
    await next()
  }
}
