import { decodeJwtPayload, signJwtES256 } from '../core/jwt'
import type { AppleOAuthConfig, OAuthClientConfig, OAuthProfile } from '../types'
import type { OAuthProvider, TokenResponse } from './oauth2'

interface OidcClaims {
  sub?: string
  email?: string
  email_verified?: boolean | 'true' | 'false'
  name?: string
  picture?: string
}

function profileFromIdToken(providerId: string, tokens: TokenResponse): OAuthProfile {
  const claims = tokens.id_token ? decodeJwtPayload<OidcClaims>(tokens.id_token) : null
  if (!claims?.sub) throw new Error(`${providerId} id_token missing subject`)
  return {
    id: claims.sub,
    email: claims.email ?? null,
    emailVerified: claims.email_verified === true || claims.email_verified === 'true',
    name: claims.name ?? null,
    image: claims.picture ?? null,
  }
}

export function googleProvider(config: OAuthClientConfig): OAuthProvider {
  return {
    id: 'google',
    authorizationEndpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
    tokenEndpoint: 'https://oauth2.googleapis.com/token',
    scopes: ['openid', 'email', 'profile'],
    clientId: config.clientId,
    usePkce: true,
    async getClientSecret() {
      return config.clientSecret
    },
    async getUserProfile(tokens) {
      return profileFromIdToken('google', tokens)
    },
  }
}

interface GithubUser {
  id: number
  login: string
  name: string | null
  email: string | null
  avatar_url: string | null
}

interface GithubEmail {
  email: string
  primary: boolean
  verified: boolean
}

export function githubProvider(config: OAuthClientConfig): OAuthProvider {
  return {
    id: 'github',
    authorizationEndpoint: 'https://github.com/login/oauth/authorize',
    tokenEndpoint: 'https://github.com/login/oauth/access_token',
    scopes: ['read:user', 'user:email'],
    clientId: config.clientId,
    usePkce: false,
    async getClientSecret() {
      return config.clientSecret
    },
    async getUserProfile(tokens) {
      const headers = {
        authorization: `Bearer ${tokens.access_token}`,
        accept: 'application/vnd.github+json',
        'user-agent': 'flare-auth',
      }
      const userResponse = await fetch('https://api.github.com/user', { headers })
      if (!userResponse.ok) throw new Error(`github /user failed: ${userResponse.status}`)
      const user = (await userResponse.json()) as GithubUser

      let email = user.email
      let emailVerified = false
      const emailsResponse = await fetch('https://api.github.com/user/emails', { headers })
      if (emailsResponse.ok) {
        const emails = (await emailsResponse.json()) as GithubEmail[]
        const primary = emails.find((e) => e.primary) ?? emails.find((e) => e.verified)
        if (primary) {
          email = primary.email
          emailVerified = primary.verified
        }
      }

      return {
        id: String(user.id),
        email,
        emailVerified,
        name: user.name ?? user.login,
        image: user.avatar_url,
      }
    },
  }
}

export function appleProvider(config: AppleOAuthConfig): OAuthProvider {
  return {
    id: 'apple',
    authorizationEndpoint: 'https://appleid.apple.com/auth/authorize',
    tokenEndpoint: 'https://appleid.apple.com/auth/token',
    scopes: ['name', 'email'],
    clientId: config.clientId,
    usePkce: false,
    responseMode: 'form_post',
    async getClientSecret() {
      const now = Math.floor(Date.now() / 1000)
      return signJwtES256(
        config.privateKey,
        { kid: config.keyId },
        {
          iss: config.teamId,
          iat: now,
          exp: now + 3600,
          aud: 'https://appleid.apple.com',
          sub: config.clientId,
        },
      )
    },
    async getUserProfile(tokens, callbackParams) {
      const profile = profileFromIdToken('apple', tokens)
      // Apple sends the user's name only on first authorization, as a `user`
      // form field on the callback rather than in the id_token.
      const userField = callbackParams.get('user')
      if (userField && !profile.name) {
        try {
          const parsed = JSON.parse(userField) as { name?: { firstName?: string; lastName?: string } }
          const name = [parsed.name?.firstName, parsed.name?.lastName].filter(Boolean).join(' ')
          if (name) profile.name = name
        } catch {
          // ignore malformed user field
        }
      }
      return profile
    },
  }
}
