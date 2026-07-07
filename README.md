# flare-auth

Cloudflare-native authentication for Workers. Zero dependencies, WebCrypto only, built directly on D1 and KV — no adapters, no Node polyfills, nothing to configure that isn't a binding you already have.

```
pnpm add flare-auth
```

## Why

Auth frameworks treat Cloudflare as a compatibility target. flare-auth treats it as the platform:

- **Zero runtime dependencies.** Pure WebCrypto. Tiny bundle, instant cold starts, no `nodejs_compat` required.
- **D1 is the database.** Ship the included `schema.sql` and you're done. No ORM, no adapter layer, no codegen.
- **KV as a session cache.** Optional read-through cache for session lookups, so hot paths skip D1 entirely.
- **Sessions done right.** Opaque 256-bit tokens, only the SHA-256 hash ever touches storage, sliding expiration, cookie + Bearer support.
- **OAuth that works on Workers.** Google, GitHub, and Apple (including the ES256 client-secret JWT and `form_post` callback) with PKCE and HMAC-signed state.

## Quickstart

**1. Create the tables**

```
wrangler d1 execute MY_DB --file=./node_modules/flare-auth/schema.sql
```

**2. Mount the handler**

```ts
import { createAuth } from 'flare-auth'

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const auth = createAuth({
      db: env.DB,
      kv: env.KV, // optional session cache
      secret: env.AUTH_SECRET,
      baseUrl: 'https://app.example.com',
      oauth: {
        github: { clientId: env.GITHUB_CLIENT_ID, clientSecret: env.GITHUB_CLIENT_SECRET },
      },
    })
    return auth.handler(request)
  },
}
```

Or with Hono:

```ts
import { Hono } from 'hono'
import { authHandler, requireAuth, sessionMiddleware } from 'flare-auth/hono'

const app = new Hono()
app.on(['GET', 'POST'], '/api/auth/*', authHandler((c) => getAuth(c.env)))
app.use('*', sessionMiddleware((c) => getAuth(c.env)))
app.get('/me', requireAuth(), (c) => c.json(c.get('user')))
```

**3. Call it**

```ts
await fetch('/api/auth/sign-up/email', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ email: 'ada@example.com', password: 'password123', name: 'Ada' }),
})
```

## Routes

All routes live under `basePath` (default `/api/auth`).

| Method | Path | Description |
| --- | --- | --- |
| POST | `/sign-up/email` | Create account with `{ email, password, name? }` |
| POST | `/sign-in/email` | Sign in with `{ email, password }` |
| POST | `/sign-out` | Revoke the current session |
| GET | `/session` | Current `{ user, session }` or nulls |
| GET | `/sign-in/:provider` | Start OAuth (`?redirect=/path` to control landing) |
| GET/POST | `/callback/:provider` | OAuth callback (configure this URL at the provider) |

Successful sign-up/sign-in sets an HttpOnly session cookie and also returns the token in the body for non-browser clients, which can send it back as `Authorization: Bearer <token>`.

## Server-side API

```ts
const auth = createAuth({ ... })

await auth.api.getSession(request)          // { user, session } | null
await auth.api.validateToken(token)         // same, from a raw token
await auth.api.signUpEmail({ email, password, name })
await auth.api.signInEmail({ email, password })
await auth.api.signOut(request)
await auth.api.revokeUserSessions(userId)   // e.g. after a password change
```

## Configuration

```ts
createAuth({
  db: env.DB,                    // D1Database (required)
  kv: env.KV,                    // KVNamespace (optional)
  secret: env.AUTH_SECRET,       // >= 16 chars, sign OAuth state (required)
  baseUrl: 'https://app.example.com', // canonical origin (required)
  basePath: '/api/auth',
  trustedOrigins: ['https://admin.example.com'],
  emailPassword: { enabled: true, minPasswordLength: 8 },
  session: {
    expiresIn: 60 * 60 * 24 * 30, // seconds; sliding, renews past half-life
    cookieName: 'flare_session',
    cacheTtl: 60,                 // KV cache TTL in seconds
  },
  oauth: {
    google: { clientId, clientSecret },
    github: { clientId, clientSecret },
    apple: { clientId, teamId, keyId, privateKey }, // privateKey = .p8 contents
    errorRedirect: '/login',      // lands with ?auth_error=<code> on failure
  },
})
```

## Security notes

- Passwords are hashed with PBKDF2-SHA256 at 100,000 iterations (the Workers runtime cap) with per-password random salts, in a versioned format so the algorithm can be upgraded later. Sign-in verifies against a dummy hash when the user doesn't exist, keeping timing consistent.
- Session tokens are 256-bit random values; storage only ever sees the SHA-256 hash.
- State-changing requests with an `Origin` header are rejected unless the origin is `baseUrl` or listed in `trustedOrigins`.
- OAuth uses PKCE where supported and HMAC-signed state, and the post-login redirect only accepts same-origin paths.
- OAuth sign-ins only auto-link to an existing account when the provider asserts the email is verified.
- If you use the KV cache, a revoked session can survive in cache for up to `cacheTtl` seconds (default 60). `signOut`/`revoke` purge the cache entry immediately; `revokeUserSessions` relies on the TTL. Set `cacheTtl` lower or omit `kv` if that window matters to you.

## Roadmap

- Passkeys (WebAuthn) with Durable Object challenge storage
- Magic links via email
- Rate limiting via Durable Objects
- Email verification + password reset flows
- Typed fetch client for SPAs
- More providers

## Example

A runnable Hono example lives in [`examples/basic-hono`](./examples/basic-hono).

## License

MIT
