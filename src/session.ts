import type { Db } from './db'
import { randomToken, sha256Hex } from './core/token'
import type { Session, SessionWithUser } from './types'

export interface SessionManagerOptions {
  db: Db
  kv?: KVNamespace
  expiresIn: number
  cacheTtl: number
}

const KV_PREFIX = 'flare-auth:session:'
// KV requires expirationTtl >= 60s.
const MIN_KV_TTL = 60

export function createSessionManager(options: SessionManagerOptions) {
  const { db, kv, expiresIn, cacheTtl } = options

  async function cacheKey(token: string): Promise<string> {
    return KV_PREFIX + (await sha256Hex(token))
  }

  return {
    async create(
      userId: string,
      meta: { ip: string | null; userAgent: string | null },
    ): Promise<{ token: string; session: Session }> {
      const token = randomToken(32)
      const tokenHash = await sha256Hex(token)
      const session = await db.createSession({
        tokenHash,
        userId,
        expiresAt: Date.now() + expiresIn * 1000,
        ip: meta.ip,
        userAgent: meta.userAgent,
      })
      return { token, session }
    },

    async validate(token: string): Promise<SessionWithUser | null> {
      if (!token) return null
      const tokenHash = await sha256Hex(token)

      if (kv) {
        const cached = await kv.get<SessionWithUser>(KV_PREFIX + tokenHash, 'json')
        if (cached && cached.session.expiresAt > Date.now()) return cached
      }

      const session = await db.getSession(tokenHash)
      if (!session) return null
      if (session.expiresAt <= Date.now()) {
        await db.deleteSession(tokenHash)
        return null
      }

      const user = await db.getUserById(session.userId)
      if (!user) {
        await db.deleteSession(tokenHash)
        return null
      }

      // Sliding expiration: extend once the session is past its half-life.
      if (session.expiresAt - Date.now() < (expiresIn * 1000) / 2) {
        session.expiresAt = Date.now() + expiresIn * 1000
        await db.extendSession(tokenHash, session.expiresAt)
      }

      const result: SessionWithUser = { session, user }
      if (kv) {
        const ttl = Math.max(MIN_KV_TTL, Math.min(cacheTtl, Math.floor((session.expiresAt - Date.now()) / 1000)))
        await kv.put(KV_PREFIX + tokenHash, JSON.stringify(result), { expirationTtl: ttl })
      }
      return result
    },

    async revoke(token: string): Promise<void> {
      if (!token) return
      const tokenHash = await sha256Hex(token)
      await db.deleteSession(tokenHash)
      if (kv) await kv.delete(KV_PREFIX + tokenHash)
    },

    async revokeAllForUser(userId: string): Promise<void> {
      // KV entries self-expire within cacheTtl; D1 is the source of truth.
      await db.deleteUserSessions(userId)
    },

    cacheKey,
  }
}

export type SessionManager = ReturnType<typeof createSessionManager>
