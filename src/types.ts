export interface User {
  id: string
  email: string
  name: string | null
  image: string | null
  emailVerified: boolean
  createdAt: number
  updatedAt: number
}

export interface Session {
  userId: string
  expiresAt: number
  createdAt: number
  ip: string | null
  userAgent: string | null
}

export interface SessionWithUser {
  session: Session
  user: User
}

export interface OAuthClientConfig {
  clientId: string
  clientSecret: string
}

export interface AppleOAuthConfig {
  clientId: string
  teamId: string
  keyId: string
  /** ES256 private key in PKCS#8 PEM format (the .p8 file contents). */
  privateKey: string
}

export interface FlareAuthConfig {
  /** D1 database holding the auth tables (see schema.sql). */
  db: D1Database
  /** Optional KV namespace used as a read cache for session lookups. */
  kv?: KVNamespace
  /** Secret for signing OAuth state. Use a long random string. */
  secret: string
  /** Canonical origin of your app, e.g. https://app.example.com */
  baseUrl: string
  /** Route prefix the handler owns. Default: /api/auth */
  basePath?: string
  /** Extra origins allowed to make state-changing requests. */
  trustedOrigins?: string[]
  emailPassword?: {
    enabled?: boolean
    minPasswordLength?: number
  }
  session?: {
    /** Session lifetime in seconds. Default: 30 days. */
    expiresIn?: number
    /** Default: flare_session */
    cookieName?: string
    /** Default: true when baseUrl is https. */
    cookieSecure?: boolean
    /** KV cache TTL in seconds. Default: 60. */
    cacheTtl?: number
  }
  oauth?: {
    google?: OAuthClientConfig
    github?: OAuthClientConfig
    apple?: AppleOAuthConfig
    /** Where to land after a failed OAuth callback. Default: / */
    errorRedirect?: string
  }
}

export interface AuthError {
  code: string
  message: string
}

export type ProviderId = 'google' | 'github' | 'apple'

export interface OAuthProfile {
  id: string
  email: string | null
  emailVerified: boolean
  name: string | null
  image: string | null
}
