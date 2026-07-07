import { Hono } from 'hono'
import { createAuth, type Auth } from 'flare-auth'
import { authHandler, requireAuth, sessionMiddleware, type AuthVariables } from 'flare-auth/hono'

interface Env {
  DB: D1Database
  KV: KVNamespace
  AUTH_SECRET: string
  GITHUB_CLIENT_ID?: string
  GITHUB_CLIENT_SECRET?: string
}

function getAuth(env: Env): Auth {
  return createAuth({
    db: env.DB,
    kv: env.KV,
    secret: env.AUTH_SECRET,
    baseUrl: 'http://localhost:8787',
    oauth:
      env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET
        ? { github: { clientId: env.GITHUB_CLIENT_ID, clientSecret: env.GITHUB_CLIENT_SECRET } }
        : undefined,
  })
}

const app = new Hono<{ Bindings: Env; Variables: AuthVariables }>()

app.on(['GET', 'POST'], '/api/auth/*', authHandler((c) => getAuth(c.env as Env)))

app.use('*', sessionMiddleware((c) => getAuth(c.env as Env)))

app.get('/', (c) => {
  const user = c.get('user')
  return c.json({ message: user ? `Hello, ${user.name ?? user.email}` : 'Hello, anonymous' })
})

app.get('/protected', requireAuth(), (c) => {
  return c.json({ secret: 'only for signed-in users', user: c.get('user') })
})

export default app
