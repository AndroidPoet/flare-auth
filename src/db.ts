import type { Session, User } from './types'

interface UserRow {
  id: string
  email: string
  name: string | null
  image: string | null
  email_verified: number
  created_at: number
  updated_at: number
}

interface SessionRow {
  token_hash: string
  user_id: string
  expires_at: number
  created_at: number
  ip: string | null
  user_agent: string | null
}

function mapUser(row: UserRow): User {
  return {
    id: row.id,
    email: row.email,
    name: row.name,
    image: row.image,
    emailVerified: row.email_verified === 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  }
}

function mapSession(row: SessionRow): Session {
  return {
    userId: row.user_id,
    expiresAt: row.expires_at,
    createdAt: row.created_at,
    ip: row.ip,
    userAgent: row.user_agent,
  }
}

export function createDb(d1: D1Database) {
  return {
    async getUserByEmail(email: string): Promise<User | null> {
      const row = await d1
        .prepare('SELECT * FROM flare_user WHERE email = ?')
        .bind(email)
        .first<UserRow>()
      return row ? mapUser(row) : null
    },

    async getUserById(id: string): Promise<User | null> {
      const row = await d1.prepare('SELECT * FROM flare_user WHERE id = ?').bind(id).first<UserRow>()
      return row ? mapUser(row) : null
    },

    async createUser(input: {
      email: string
      name: string | null
      image: string | null
      emailVerified: boolean
    }): Promise<User> {
      const now = Date.now()
      const id = crypto.randomUUID()
      await d1
        .prepare(
          'INSERT INTO flare_user (id, email, name, image, email_verified, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
        )
        .bind(id, input.email, input.name, input.image, input.emailVerified ? 1 : 0, now, now)
        .run()
      return {
        id,
        email: input.email,
        name: input.name,
        image: input.image,
        emailVerified: input.emailVerified,
        createdAt: now,
        updatedAt: now,
      }
    },

    async createCredential(userId: string, passwordHash: string): Promise<void> {
      const now = Date.now()
      await d1
        .prepare(
          'INSERT INTO flare_credential (user_id, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?)',
        )
        .bind(userId, passwordHash, now, now)
        .run()
    },

    async getCredential(userId: string): Promise<string | null> {
      const row = await d1
        .prepare('SELECT password_hash FROM flare_credential WHERE user_id = ?')
        .bind(userId)
        .first<{ password_hash: string }>()
      return row?.password_hash ?? null
    },

    async createSession(input: {
      tokenHash: string
      userId: string
      expiresAt: number
      ip: string | null
      userAgent: string | null
    }): Promise<Session> {
      const now = Date.now()
      await d1
        .prepare(
          'INSERT INTO flare_session (token_hash, user_id, expires_at, created_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?)',
        )
        .bind(input.tokenHash, input.userId, input.expiresAt, now, input.ip, input.userAgent)
        .run()
      return {
        userId: input.userId,
        expiresAt: input.expiresAt,
        createdAt: now,
        ip: input.ip,
        userAgent: input.userAgent,
      }
    },

    async getSession(tokenHash: string): Promise<Session | null> {
      const row = await d1
        .prepare('SELECT * FROM flare_session WHERE token_hash = ?')
        .bind(tokenHash)
        .first<SessionRow>()
      return row ? mapSession(row) : null
    },

    async extendSession(tokenHash: string, expiresAt: number): Promise<void> {
      await d1
        .prepare('UPDATE flare_session SET expires_at = ? WHERE token_hash = ?')
        .bind(expiresAt, tokenHash)
        .run()
    },

    async deleteSession(tokenHash: string): Promise<void> {
      await d1.prepare('DELETE FROM flare_session WHERE token_hash = ?').bind(tokenHash).run()
    },

    async deleteUserSessions(userId: string): Promise<void> {
      await d1.prepare('DELETE FROM flare_session WHERE user_id = ?').bind(userId).run()
    },

    async getAccountUserId(provider: string, providerAccountId: string): Promise<string | null> {
      const row = await d1
        .prepare('SELECT user_id FROM flare_account WHERE provider = ? AND provider_account_id = ?')
        .bind(provider, providerAccountId)
        .first<{ user_id: string }>()
      return row?.user_id ?? null
    },

    async createAccount(provider: string, providerAccountId: string, userId: string): Promise<void> {
      await d1
        .prepare(
          'INSERT INTO flare_account (provider, provider_account_id, user_id, created_at) VALUES (?, ?, ?, ?)',
        )
        .bind(provider, providerAccountId, userId, Date.now())
        .run()
    },
  }
}

export type Db = ReturnType<typeof createDb>
