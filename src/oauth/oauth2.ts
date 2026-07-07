import { b64url, utf8 } from '../core/encoding'
import { hmacSign, hmacVerify, randomToken } from '../core/token'
import type { OAuthProfile } from '../types'

export interface OAuthProvider {
  id: string
  authorizationEndpoint: string
  tokenEndpoint: string
  scopes: string[]
  clientId: string
  usePkce: boolean
  /** Apple requires form_post when requesting name/email scopes. */
  responseMode?: 'form_post'
  extraAuthParams?: Record<string, string>
  getClientSecret(): Promise<string>
  getUserProfile(tokens: TokenResponse, callbackParams: URLSearchParams): Promise<OAuthProfile>
}

export interface TokenResponse {
  access_token: string
  id_token?: string
  token_type?: string
  expires_in?: number
  refresh_token?: string
  scope?: string
}

export interface OAuthState {
  state: string
  codeVerifier: string | null
  redirect: string
}

export async function encodeState(secret: string, state: OAuthState): Promise<string> {
  const payload = b64url(utf8(JSON.stringify(state)))
  const sig = await hmacSign(secret, payload)
  return `${payload}.${sig}`
}

export async function decodeState(secret: string, value: string): Promise<OAuthState | null> {
  const dot = value.lastIndexOf('.')
  if (dot === -1) return null
  const payload = value.slice(0, dot)
  const sig = value.slice(dot + 1)
  if (!(await hmacVerify(secret, payload, sig))) return null
  try {
    const decoded = JSON.parse(
      new TextDecoder().decode(
        Uint8Array.from(atob(payload.replaceAll('-', '+').replaceAll('_', '/')), (c) =>
          c.charCodeAt(0),
        ),
      ),
    ) as OAuthState
    if (typeof decoded.state !== 'string' || typeof decoded.redirect !== 'string') return null
    return decoded
  } catch {
    return null
  }
}

async function pkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', utf8(verifier))
  return b64url(digest)
}

export async function buildAuthorizationRequest(
  provider: OAuthProvider,
  redirectUri: string,
  redirect: string,
): Promise<{ url: string; state: OAuthState }> {
  const state = randomToken(16)
  const codeVerifier = provider.usePkce ? randomToken(32) : null

  const url = new URL(provider.authorizationEndpoint)
  url.searchParams.set('response_type', 'code')
  url.searchParams.set('client_id', provider.clientId)
  url.searchParams.set('redirect_uri', redirectUri)
  url.searchParams.set('state', state)
  if (provider.scopes.length > 0) url.searchParams.set('scope', provider.scopes.join(' '))
  if (codeVerifier) {
    url.searchParams.set('code_challenge', await pkceChallenge(codeVerifier))
    url.searchParams.set('code_challenge_method', 'S256')
  }
  if (provider.responseMode) url.searchParams.set('response_mode', provider.responseMode)
  for (const [k, v] of Object.entries(provider.extraAuthParams ?? {})) url.searchParams.set(k, v)

  return { url: url.toString(), state: { state, codeVerifier, redirect } }
}

export async function exchangeCode(
  provider: OAuthProvider,
  code: string,
  redirectUri: string,
  codeVerifier: string | null,
): Promise<TokenResponse> {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirectUri,
    client_id: provider.clientId,
    client_secret: await provider.getClientSecret(),
  })
  if (codeVerifier) body.set('code_verifier', codeVerifier)

  const response = await fetch(provider.tokenEndpoint, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      accept: 'application/json',
    },
    body,
  })
  if (!response.ok) {
    throw new Error(`token exchange failed for ${provider.id}: ${response.status}`)
  }
  const tokens = (await response.json()) as TokenResponse
  if (!tokens.access_token && !tokens.id_token) {
    throw new Error(`token exchange for ${provider.id} returned no tokens`)
  }
  return tokens
}
