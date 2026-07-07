import { describe, expect, it } from 'vitest'
import { parseCookies, serializeCookie } from '../src/core/cookie'
import { b64url, b64urlDecode, timingSafeEqual, utf8 } from '../src/core/encoding'
import { hashPassword, verifyPassword } from '../src/core/password'
import { hmacSign, hmacVerify, randomToken, sha256Hex } from '../src/core/token'
import { decodeState, encodeState } from '../src/oauth/oauth2'

describe('encoding', () => {
  it('round-trips base64url', () => {
    const bytes = crypto.getRandomValues(new Uint8Array(33))
    expect(b64urlDecode(b64url(bytes))).toEqual(bytes)
  })

  it('timingSafeEqual compares correctly', () => {
    expect(timingSafeEqual(utf8('abc'), utf8('abc'))).toBe(true)
    expect(timingSafeEqual(utf8('abc'), utf8('abd'))).toBe(false)
    expect(timingSafeEqual(utf8('abc'), utf8('abcd'))).toBe(false)
  })
})

describe('password', () => {
  it('hashes and verifies', async () => {
    const hash = await hashPassword('correct horse battery staple')
    expect(hash.startsWith('pbkdf2-sha256$100000$')).toBe(true)
    expect(await verifyPassword('correct horse battery staple', hash)).toBe(true)
    expect(await verifyPassword('wrong password', hash)).toBe(false)
  })

  it('produces unique salts', async () => {
    const [a, b] = await Promise.all([hashPassword('same'), hashPassword('same')])
    expect(a).not.toBe(b)
  })

  it('rejects malformed stored hashes', async () => {
    expect(await verifyPassword('x', 'garbage')).toBe(false)
    expect(await verifyPassword('x', 'pbkdf2-sha256$notanumber$a$b')).toBe(false)
    expect(await verifyPassword('x', 'pbkdf2-sha256$99999999$a$b')).toBe(false)
  })
})

describe('tokens', () => {
  it('generates url-safe random tokens', () => {
    const token = randomToken(32)
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(randomToken(32)).not.toBe(token)
  })

  it('sha256Hex is deterministic', async () => {
    expect(await sha256Hex('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    )
  })

  it('hmac signs and verifies', async () => {
    const sig = await hmacSign('secret', 'payload')
    expect(await hmacVerify('secret', 'payload', sig)).toBe(true)
    expect(await hmacVerify('secret', 'tampered', sig)).toBe(false)
    expect(await hmacVerify('other-secret', 'payload', sig)).toBe(false)
  })
})

describe('oauth state', () => {
  it('round-trips signed state', async () => {
    const state = { state: 'abc', codeVerifier: 'ver', redirect: '/dashboard' }
    const encoded = await encodeState('secret-secret-secret', state)
    expect(await decodeState('secret-secret-secret', encoded)).toEqual(state)
  })

  it('rejects tampered or foreign state', async () => {
    const encoded = await encodeState('secret-secret-secret', {
      state: 'abc',
      codeVerifier: null,
      redirect: '/',
    })
    expect(await decodeState('another-secret!!', encoded)).toBeNull()
    expect(await decodeState('secret-secret-secret', encoded + 'x')).toBeNull()
    expect(await decodeState('secret-secret-secret', 'not-a-state')).toBeNull()
  })
})

describe('cookies', () => {
  it('parses cookie headers', () => {
    expect(parseCookies('a=1; b=hello%20world; malformed')).toEqual({
      a: '1',
      b: 'hello world',
    })
    expect(parseCookies(null)).toEqual({})
  })

  it('serializes with sane defaults', () => {
    const cookie = serializeCookie('name', 'value', { maxAge: 60, secure: true })
    expect(cookie).toContain('name=value')
    expect(cookie).toContain('Max-Age=60')
    expect(cookie).toContain('HttpOnly')
    expect(cookie).toContain('Secure')
    expect(cookie).toContain('SameSite=Lax')
  })
})
